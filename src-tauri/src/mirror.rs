// Siteyi çevrimdışı görüntülenebilecek yerel bir kopyasına dönüştürür: yalnızca sayfanın
// HTML'ini değil, CSS/JS/görsel/yazı tipi gibi bağlı tüm varlıkları da indirir ve
// bağlantıları yerel göreli yollara yeniden yazar. Yalnızca normal GET istekleri yapılır
// (tarayıcı gibi davranır), robots.txt'e uyar; saldırı verisi veya kimlik bilgisi göndermez.
use crate::scanner::robots_groups;
use reqwest::{Client, Url};
use scraper::{Html, Selector};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

const MIRROR_MAX: usize = 150;
const ASSET_MAX_BYTES: usize = 15_000_000;
const UA: &str = "Webbde/0.3 (site kopyalama, pasif)";

fn sel(s: &str) -> Selector { Selector::parse(s).unwrap() }

fn sanitize(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() { if c.is_ascii_alphanumeric() || "._-".contains(c) { o.push(c) } else { o.push('_') } }
    if o.is_empty() { o = "_".into(); }
    o.chars().take(120).collect()
}

fn key(u: &Url) -> String { let mut x = u.clone(); x.set_fragment(None); x.to_string().trim_end_matches('/').to_string() }

// URL'i, kopya klasörü içindeki göreli bir yola çevirir. is_page=true ise uzantısız yollar
// bir klasör sayılıp içine index.html konur (örn. /hakkimizda -> hakkimizda/index.html).
fn local_path(u: &Url, is_page: bool) -> PathBuf {
    let host = sanitize(u.host_str().unwrap_or("site"));
    let mut segs: Vec<String> = u.path().split('/').filter(|s| !s.is_empty()).map(sanitize).collect();
    if let Some(q) = u.query() {
        if !q.is_empty() {
            let qn = sanitize(q);
            match segs.pop() {
                Some(last) => match last.rsplit_once('.') {
                    Some((stem, ext)) => segs.push(format!("{stem}__{qn}.{ext}")),
                    None => segs.push(format!("{last}__{qn}")),
                },
                None => segs.push(format!("index__{qn}")),
            }
        }
    }
    let mut path = PathBuf::from(host);
    if segs.is_empty() { path.push("index.html"); return path; }
    let last_has_ext = segs.last().map_or(false, |s| s.contains('.'));
    if is_page && !last_has_ext {
        for s in &segs { path.push(s); }
        path.push("index.html");
    } else {
        for s in &segs { path.push(s); }
    }
    path
}

// from_file'ın bulunduğu klasörden to_file'a göreli yol metni üretir (ikisi de kök klasöre göre).
fn rel_path_str(from_file: &Path, to_file: &Path) -> String {
    let from_dir = from_file.parent().unwrap_or_else(|| Path::new(""));
    let fc: Vec<_> = from_dir.components().collect();
    let tc: Vec<_> = to_file.components().collect();
    let mut i = 0;
    while i < fc.len() && i < tc.len() && fc[i] == tc[i] { i += 1; }
    let ups = fc.len().saturating_sub(i);
    let mut out = String::new();
    for _ in 0..ups { out.push_str("../"); }
    for comp in &tc[i..] { out.push_str(&comp.as_os_str().to_string_lossy()); out.push('/'); }
    if out.ends_with('/') { out.pop(); }
    if out.is_empty() { ".".to_string() } else { out }
}

fn write_file(root: &Path, rel: &Path, data: &[u8]) -> Result<(), String> {
    let full = root.join(rel);
    if let Some(parent) = full.parent() { std::fs::create_dir_all(parent).map_err(|e| e.to_string())?; }
    std::fs::write(&full, data).map_err(|e| e.to_string())
}

async fn fetch_bytes(c: &Client, u: &Url) -> Option<Vec<u8>> {
    let r = c.get(u.clone()).send().await.ok()?;
    if !r.status().is_success() { return None; }
    let b = r.bytes().await.ok()?;
    if b.len() > ASSET_MAX_BYTES { return None; }
    Some(b.to_vec())
}

// CSS içindeki url(...) referanslarını bulup yerine @@ASSET<n>@@ yer tutucusu koyar;
// bulunan hedef adresleri de döndürür (data: URI'leri atlanır).
fn extract_css_refs(css: &str, base: &Url) -> (String, Vec<Url>) {
    let mut out = String::with_capacity(css.len());
    let mut refs: Vec<Url> = vec![];
    let mut rest = css;
    loop {
        match rest.find("url(") {
            None => { out.push_str(rest); break; }
            Some(pos) => {
                out.push_str(&rest[..pos + 4]);
                let after = &rest[pos + 4..];
                let Some(end) = after.find(')') else { out.push_str(after); break };
                let raw = &after[..end];
                let unquoted = raw.trim().trim_matches(|c| c == '\'' || c == '"');
                if !unquoted.is_empty() && !unquoted.starts_with("data:") {
                    if let Ok(au) = base.join(unquoted) {
                        let idx = refs.len();
                        refs.push(au);
                        out.push_str(&format!("\"@@ASSET{idx}@@\""));
                    } else { out.push_str(raw); }
                } else { out.push_str(raw); }
                out.push(')');
                rest = &after[end + 1..];
            }
        }
    }
    (out, refs)
}

fn walk(dir: &Path) -> Vec<PathBuf> {
    let mut out = vec![];
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        if let Ok(rd) = std::fs::read_dir(&d) {
            for e in rd.flatten() {
                let p = e.path();
                if p.is_dir() { stack.push(p.clone()); }
                out.push(p);
            }
        }
    }
    out
}

fn zip_dir(src: &Path, zip_path: &Path) -> Result<(), String> {
    let file = std::fs::File::create(zip_path).map_err(|e| e.to_string())?;
    let mut zw = zip::ZipWriter::new(file);
    let opts = zip::write::FileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    let mut buf = Vec::new();
    for entry in walk(src) {
        let rel = entry.strip_prefix(src).map_err(|e| e.to_string())?;
        let name = rel.to_string_lossy().replace('\\', "/");
        if entry.is_dir() {
            if !name.is_empty() { zw.add_directory(name, opts.clone()).map_err(|e| e.to_string())?; }
        } else {
            zw.start_file(name, opts.clone()).map_err(|e| e.to_string())?;
            buf.clear();
            let mut fh = std::fs::File::open(&entry).map_err(|e| e.to_string())?;
            std::io::Read::read_to_end(&mut fh, &mut buf).map_err(|e| e.to_string())?;
            zw.write_all(&buf).map_err(|e| e.to_string())?;
        }
    }
    zw.finish().map_err(|e| e.to_string())?;
    Ok(())
}

pub async fn run(input: String, depth: usize, cancel: Arc<AtomicBool>, prog: &(dyn Fn(String) + Send + Sync)) -> Result<(String, usize, usize, u64), String> {
    let mut u = input.trim().to_string();
    if !u.contains("://") { u = format!("https://{u}"); }
    let start = Url::parse(&u).map_err(|_| "Geçersiz adres. Örnek: ornek.com".to_string())?;
    if !matches!(start.scheme(), "http" | "https") || start.host_str().is_none() { return Err("Yalnızca http ve https desteklenir.".into()); }
    let host = start.host_str().unwrap().to_string();
    // Arayüzde "Tüm site" seçeneği 0 değerini gönderir; bu durumda kopyalama üst sınırını kullanırız.
    let limit = if depth == 0 { MIRROR_MAX } else { depth.clamp(1, MIRROR_MAX) };

    let c = Client::builder().user_agent(UA).timeout(Duration::from_secs(20)).build().map_err(|e| e.to_string())?;

    prog("robots.txt okunuyor".into());
    let robots_txt = match start.join("/robots.txt") {
        Ok(ru) => match c.get(ru).send().await { Ok(r) if r.status().is_success() => r.text().await.unwrap_or_default(), _ => String::new() },
        Err(_) => String::new(),
    };
    let (_, star) = robots_groups(&robots_txt);

    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let root = std::env::temp_dir().join(format!("webbde-mirror-{}-{}", sanitize(&host), stamp));
    std::fs::create_dir_all(&root).map_err(|e| e.to_string())?;

    let mut seen_pages: HashSet<String> = HashSet::new();
    let mut seen_assets: HashSet<String> = HashSet::new();
    let mut asset_local: HashMap<String, PathBuf> = HashMap::new();
    let mut q: VecDeque<Url> = VecDeque::new();
    seen_pages.insert(key(&start));
    q.push_back(start);

    let (mut n_pages, mut n_assets, mut total_bytes) = (0usize, 0usize, 0u64);

    'pages: while let Some(cur) = q.pop_front() {
        if n_pages >= limit { break; }
        if cancel.load(Ordering::Relaxed) { prog("Kopyalama durduruldu; o ana kadarki sonuç kaydediliyor".into()); break; }
        if star.iter().any(|r| cur.path().starts_with(r.as_str())) { continue; }
        prog(format!("Sayfa kopyalanıyor ({}/{}): {}", n_pages + 1, limit, cur.path()));
        tokio::time::sleep(Duration::from_millis(200)).await;
        let Ok(r) = c.get(cur.clone()).send().await else { continue };
        if !r.status().is_success() { continue; }
        let ct = r.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        if !ct.contains("html") { continue; }
        let page_url = r.url().clone();
        let Ok(body) = r.text().await else { continue };
        n_pages += 1;
        let page_rel = local_path(&page_url, true);

        let doc = Html::parse_document(&body);
        // --- varlıkları topla (CSS, JS, görsel, ikon, video/ses kaynağı); HTML'deki yazıldığı ham
        // hâli de saklanır, çünkü yeniden yazarken metinde geçen tam olarak o dizeyi aramamız gerekir.
        let mut asset_urls: Vec<(String, Url, bool)> = vec![]; // (ham değer, çözümlenmiş adres, css_mi)
        for (csel, attr, is_css) in [
            ("link[rel=stylesheet]", "href", true), ("script[src]", "src", false),
            ("img[src]", "src", false), ("source[src]", "src", false),
            ("video[src]", "src", false), ("audio[src]", "src", false),
            ("link[rel~=icon]", "href", false), ("link[rel=manifest]", "href", false),
        ] {
            for e in doc.select(&sel(csel)) {
                if let Some(v) = e.value().attr(attr) {
                    if let Ok(au) = page_url.join(v) { if matches!(au.scheme(), "http" | "https") { asset_urls.push((v.to_string(), au, is_css)); } }
                }
            }
        }
        // --- aynı siteye giden sayfa bağlantılarını kuyruğa ekle
        for e in doc.select(&sel("a[href]")) {
            if let Some(href) = e.value().attr("href") {
                if let Ok(au) = page_url.join(href) {
                    if au.host_str() == Some(host.as_str()) && matches!(au.scheme(), "http" | "https") {
                        let k = key(&au);
                        if !seen_pages.contains(&k) && seen_pages.len() < MIRROR_MAX * 6 { seen_pages.insert(k); q.push_back(au); }
                    }
                }
                if cancel.load(Ordering::Relaxed) { break 'pages; }
            }
        }

        // --- varlıkları indir
        for (_, au, is_css) in &asset_urls {
            if cancel.load(Ordering::Relaxed) { break; }
            let ak = key(au);
            if seen_assets.contains(&ak) { continue; }
            let Some(bytes) = fetch_bytes(&c, au).await else { seen_assets.insert(ak); continue };
            seen_assets.insert(ak.clone());
            total_bytes += bytes.len() as u64;
            let rp = local_path(au, false);
            if *is_css {
                let css_text = String::from_utf8_lossy(&bytes).into_owned();
                let (mut rewritten, refs) = extract_css_refs(&css_text, au);
                for (idx, ru) in refs.iter().enumerate() {
                    let rk = key(ru);
                    let target = if let Some(existing) = asset_local.get(&rk) { Some(existing.clone()) } else if let Some(b2) = fetch_bytes(&c, ru).await {
                        total_bytes += b2.len() as u64;
                        let rp2 = local_path(ru, false);
                        if write_file(&root, &rp2, &b2).is_ok() { n_assets += 1; asset_local.insert(rk.clone(), rp2.clone()); seen_assets.insert(rk); Some(rp2) } else { None }
                    } else { None };
                    if let Some(t) = target {
                        let relstr = rel_path_str(&rp, &t);
                        rewritten = rewritten.replace(&format!("\"@@ASSET{idx}@@\""), &format!("\"{relstr}\""));
                    }
                }
                let _ = write_file(&root, &rp, rewritten.as_bytes());
            } else {
                let _ = write_file(&root, &rp, &bytes);
            }
            n_assets += 1;
            asset_local.insert(ak, rp);
        }

        // --- HTML içindeki bağlantıları yerel göreli yollara çevir (yazıldığı tam dizeyi arayıp değiştirir)
        let mut html = body.clone();
        for (raw, au, _) in &asset_urls {
            if let Some(rp) = asset_local.get(&key(au)) {
                let relstr = rel_path_str(&page_rel, rp);
                html = html.replace(&format!("\"{raw}\""), &format!("\"{relstr}\""));
                html = html.replace(&format!("'{raw}'"), &format!("'{relstr}'"));
            }
        }
        for e in doc.select(&sel("a[href]")) {
            if let Some(href) = e.value().attr("href") {
                if let Ok(au) = page_url.join(href) {
                    if au.host_str() == Some(host.as_str()) && matches!(au.scheme(), "http" | "https") {
                        let target_rel = local_path(&au, true);
                        let relstr = rel_path_str(&page_rel, &target_rel);
                        html = html.replace(&format!("\"{href}\""), &format!("\"{relstr}\""));
                        html = html.replace(&format!("'{href}'"), &format!("'{relstr}'"));
                    }
                }
            }
        }
        let _ = write_file(&root, &page_rel, html.as_bytes());
    }

    prog("Arşiv (zip) oluşturuluyor".into());
    let zip_path = root.with_file_name(format!("{}.zip", root.file_name().and_then(|n| n.to_str()).unwrap_or("webbde-mirror")));
    zip_dir(&root, &zip_path)?;
    let _ = std::fs::remove_dir_all(&root);
    Ok((zip_path.to_string_lossy().into_owned(), n_pages, n_assets, total_bytes))
}
