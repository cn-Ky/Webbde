// Aktif açık testi (yalnızca sahiplik doğrulanınca), mobil/tasarım ve backend analizi.
// Aktif testler veri değiştirmez: GET/TRACE dışında istek yok, bulunan dosya içeriği rapora yazılmaz.
use crate::scanner::{add, sel, Finding};
use reqwest::{redirect::Policy, Client, Url};
use scraper::Html;
use std::time::{Duration, Instant};

const EVIL: &str = "webbde-test.invalid";

fn client() -> Option<Client> { Client::builder().user_agent("Webbde/0.4 (yetkili test)").redirect(Policy::none()).timeout(Duration::from_secs(10)).build().ok() }
async fn get(c: &Client, u: Url) -> Option<(u16, String)> {
    tokio::time::sleep(Duration::from_millis(150)).await;
    let mut r = c.get(u).send().await.ok()?;
    let st = r.status().as_u16();
    let mut b = vec![];
    while b.len() < 200_000 { match r.chunk().await { Ok(Some(x)) => b.extend_from_slice(&x), _ => break } }
    Some((st, String::from_utf8_lossy(&b).into_owned()))
}
fn with(u: &Url, k: &str, v: &str) -> Url { let mut x = u.clone(); x.set_query(None); x.query_pairs_mut().append_pair(k, v); x }
fn local(u: &Url) -> bool {
    let h = u.host_str().unwrap_or("").trim_matches(['[', ']']);
    h == "localhost" || h.parse::<std::net::IpAddr>().map_or(false, |ip| match ip { std::net::IpAddr::V4(a) => a.is_loopback() || a.is_private(), std::net::IpAddr::V6(a) => a.is_loopback() })
}

pub async fn active(base: &Url, token: &str, f: &mut Vec<Finding>, prog: &(dyn Fn(String) + Send + Sync)) -> Result<(), String> {
    let c = client().ok_or("İstemci kurulamadı")?;
    let j = |p: &str| base.join(p).map_err(|e| e.to_string());
    if !local(base) {
        let ok = token.len() >= 16 && get(&c, j("/.well-known/webbde.txt")?).await.map_or(false, |(s, b)| s == 200 && b.trim() == token);
        if !ok { return Err(format!("Aktif test için sahiplik doğrulanamadı. Sitenize /.well-known/webbde.txt dosyasını, içinde yalnızca şu kodla ekleyin: {token}")); }
    }
    prog("Açıkta kalan hassas dosyalar aranıyor".into());
    let files: [(&str, &[&str]); 15] = [("/.env", &["DB_", "APP_KEY", "SECRET", "PASSWORD"]), ("/.git/HEAD", &["ref: refs/"]), ("/.git/config", &["[core]"]),
        ("/database.sql", &["CREATE TABLE", "INSERT INTO"]), ("/backup.zip", &["PK\u{3}\u{4}"]), ("/phpinfo.php", &["phpinfo()"]),
        ("/server-status", &["Apache Server Status"]), ("/actuator/env", &["propertySources"]), ("/.DS_Store", &["Bud1"]),
        ("/.htpasswd", &[":$"]), ("/config.json", &["password", "secret", "api_key"]), ("/docker-compose.yml", &["services:"]),
        ("/wp-config.php.bak", &["DB_PASSWORD"]), ("/.aws/credentials", &["aws_access_key_id"]), ("/id_rsa", &["BEGIN OPENSSH PRIVATE KEY", "BEGIN RSA PRIVATE KEY"])];
    let mut open = vec![];
    for (p, sig) in files {
        if let Some((200, b)) = get(&c, j(p)?).await { if !b.trim_start().starts_with("<!") && sig.iter().any(|s| b.contains(s)) || p == "/phpinfo.php" && b.contains("phpinfo()") { open.push(p); } }
    }
    add(f, "sec", "high", Some(open.is_empty()), "Açıkta kalan hassas dosyalar", format!("Herkese açık: {}", open.join(", ")), "CWE-538 · OWASP A05:2021", &["Dosyaları web kökünden kaldırın, sunucuda `.` ile başlayan yolları engelleyin.", "Sızmış olabilecek tüm parola ve anahtarları hemen değiştirin."]);
    let mut list = vec![];
    for p in ["/uploads/", "/images/", "/assets/", "/backup/"] { if get(&c, j(p)?).await.map_or(false, |(s, b)| s == 200 && b.contains("Index of /")) { list.push(p); } }
    add(f, "sec", "med", Some(list.is_empty()), "Dizin listeleme", format!("İçeriği listelenen klasörler: {}", list.join(", ")), "CWE-548", &["nginx: `autoindex off;` — Apache: `Options -Indexes`."]);

    prog("Yönetim paneli adresleri kontrol ediliyor".into());
    let mut admin = vec![];
    for p in ["/wp-admin/", "/wp-login.php", "/administrator/", "/admin/", "/phpmyadmin/", "/user/login", "/_profiler/"] {
        if let Some((st, b)) = get(&c, j(p)?).await { if st == 200 && !b.to_lowercase().contains("404") { admin.push(p); } }
    }
    if !admin.is_empty() {
        add(f, "sec", "low", None, "Yönetim paneli dışarıdan erişilebilir", format!("Bulunan adresler: {}. Bir panelin var olması başlı başına açık değildir; ama saldırganların ilk denediği adreslerdir.", admin.join(", ")), "CWE-284", &[
            "Panele IP kısıtlaması veya VPN arkasında erişim koyun.", "Çok faktörlü kimlik doğrulama (2FA) açın.", "Giriş denemelerine hız sınırlaması (rate limit) ekleyin.", "Varsayılan yönetici kullanıcı adını değiştirin."]);
    }

    prog("CORS, yönlendirme, XSS ve SQL hata testleri".into());
    if let Ok(r) = c.get(base.clone()).header("origin", format!("https://{EVIL}")).send().await {
        let h = |n: &str| r.headers().get(n).and_then(|v| v.to_str().ok()).unwrap_or("").to_string();
        let bad = h("access-control-allow-origin").contains(EVIL);
        add(f, "sec", "high", if !bad { Some(true) } else if h("access-control-allow-credentials") == "true" { Some(false) } else { None }, "CORS köken yansıtma", "Sunucu rastgele bir kökeni kabul ediyor.", "CWE-942", &["İzinli kökenleri sabit bir listeyle karşılaştırın; gelen `Origin` değerini aynen geri yazmayın."]);
    }
    let mut redir = vec![];
    for k in ["next", "url", "redirect", "return"] {
        if let Ok(r) = c.get(with(base, k, &format!("https://{EVIL}/"))).send().await {
            let loc = r.headers().get("location").and_then(|v| v.to_str().ok()).and_then(|l| base.join(l).ok());
            if loc.map_or(false, |l| l.host_str() == Some(EVIL)) { redir.push(k); }
        }
    }
    add(f, "sec", "med", Some(redir.is_empty()), "Açık yönlendirme", format!("Dış adrese yönlendiren parametreler: {}", redir.join(", ")), "CWE-601", &["Yalnızca göreli yollara veya izin listesindeki alanlara yönlendirin."]);
    let (mut xss, mut sql) = (vec![], vec![]);
    let baseline = get(&c, base.clone()).await.map(|x| x.1.to_lowercase()).unwrap_or_default();
    for k in ["q", "s", "search", "id", "page"] {
        if get(&c, with(base, k, "wb\"'<wbx7>")).await.map_or(false, |x| x.1.contains("<wbx7>")) { xss.push(k); }
        if let Some((_, b)) = get(&c, with(base, k, "1'")).await {
            let b = b.to_lowercase();
            if ["sql syntax", "sqlstate", "unclosed quotation", "sqlite3::", "pg_query", "ora-01756"].iter().any(|e| b.contains(e) && !baseline.contains(e)) { sql.push(k); }
        }
    }
    add(f, "sec", "high", Some(xss.is_empty()), "Yansıyan XSS belirtisi", format!("Kodlanmadan geri yazılan parametreler: {}", xss.join(", ")), "CWE-79", &["Çıktıyı bağlama göre kodlayın; şablon motorunun otomatik kaçışını açık tutun.", "İkinci savunma olarak sıkı bir CSP ekleyin."]);
    add(f, "sec", "high", Some(sql.is_empty()), "SQL enjeksiyonu belirtisi", format!("Veritabanı hatası tetikleyen parametreler: {}", sql.join(", ")), "CWE-89 · OWASP A03:2021", &["Sorguları parametreli (prepared statement) yazın, metin birleştirmeyin.", "Veritabanı hatalarını kullanıcıya göstermeyin."]);
    let trace = c.request(reqwest::Method::TRACE, base.clone()).send().await.map_or(false, |r| r.status() == 200);
    add(f, "sec", "low", Some(!trace), "TRACE yöntemi", "Sunucu TRACE isteğini kabul ediyor.", "CWE-693", &["TRACE yöntemini sunucu ayarından kapatın."]);

    prog("Komut enjeksiyonu, dizin geçişi ve şablon enjeksiyonu deneniyor".into());
    let mut cmdi = vec![];
    'k1: for k in ["q", "cmd", "name", "host", "ip", "file"] {
        for payload in ["; id", "| id", "`id`", "$(id)"] {
            if let Some((_, b)) = get(&c, with(base, k, payload)).await {
                if b.contains("uid=") && b.contains("gid=") && !baseline.contains("uid=") { cmdi.push(k); continue 'k1; }
            }
        }
    }
    add(f, "sec", "high", Some(cmdi.is_empty()), "Komut enjeksiyonu belirtisi", format!("Sunucu komutu çalıştırıp çıktısını döndüren parametreler: {}", cmdi.join(", ")), "CWE-78 · OWASP A03:2021", &[
        "Kullanıcı girdisini kabuk komutuna asla birleştirmeyin; işletim sistemi çağrısı yerine dilin kendi kütüphane fonksiyonlarını kullanın.",
        "Kaçınılmazsa girdiyi izin listesiyle (whitelist) doğrulayın, kabuk yorumlamasını kapatan API'leri (ör. `execve` dizi biçimi) tercih edin.",
        "Uygulamayı dosya sistemine ve ağa en düşük yetkiyle erişen ayrı bir sistem kullanıcısıyla çalıştırın."]);

    let mut trav = vec![];
    'k2: for k in ["file", "path", "page", "include", "doc", "download", "template"] {
        for payload in ["../../../../../../etc/passwd", "..%2f..%2f..%2f..%2f..%2f..%2fetc%2fpasswd", "....//....//....//....//etc/passwd"] {
            if let Some((_, b)) = get(&c, with(base, k, payload)).await {
                if b.contains("root:x:0:0") { trav.push(k); continue 'k2; }
            }
        }
    }
    add(f, "sec", "high", Some(trav.is_empty()), "Dizin/dosya yolu geçişi (path traversal)", format!("Sunucu dışındaki dosyaları okutabilen parametreler: {}", trav.join(", ")), "CWE-22 · OWASP A01:2021", &[
        "Dosya adını kullanıcıdan doğrudan almayın; izin verilen dosyalar için sabit bir eşleme (id → yol) kullanın.",
        "Yol bileşenlerini normalize edip kök dizin dışına çıkan istekleri reddedin (`..` dizisini ayrıştırıp engelleyin).",
        "Dosya okuma işlemini chroot/sandbox dizinine veya en düşük yetkili kullanıcıya sınırlayın."]);

    let mut ssti = vec![];
    for k in ["name", "q", "search", "template", "title"] {
        for payload in ["{{7*7}}", "${7*7}", "#{7*7}", "<%= 7*7 %>"] {
            if let Some((_, b)) = get(&c, with(base, k, payload)).await {
                if b.contains("49") && !baseline.contains("49") { ssti.push(k); break; }
            }
        }
    }
    ssti.dedup();
    add(f, "sec", "high", Some(ssti.is_empty()), "Sunucu taraflı şablon enjeksiyonu (SSTI) belirtisi", format!("Şablon ifadesi hesaplanan parametreler: {}", ssti.join(", ")), "CWE-1336 · OWASP A03:2021", &[
        "Kullanıcı girdisini şablon motoruna ham metin olarak vermeyin; yalnızca önceden tanımlı değişkenlere veri olarak bağlayın.",
        "Şablonları önceden derleyin, kullanıcıdan şablon dizesi kabul etmeyin.",
        "Şablon motorunu sandbox/logic-less modda çalıştırın (ör. Mustache gibi mantık içermeyen motorlar)."]);
    Ok(())
}

// Dışarıdan gözlenebilen backend davranışı
pub async fn backend(base: &Url, status: u16, f: &mut Vec<Finding>) {
    let Some(c) = client() else { return };
    add(f, "back", "high", Some(status < 500), "Ana sayfa sunucu hatası", format!("HTTP {status}"), "HTTP 5xx", &["Sunucu günlüklerinden hatanın kaynağını bulun."]);
    if let Ok(u) = base.join("/webbde-olmayan-sayfa-7f3a9") {
        if let Some((st, b)) = get(&c, u).await {
            add(f, "back", "med", Some(st == 404 || st == 410), "Olmayan sayfa yanıtı", format!("404 yerine HTTP {st} dönüyor."), "Soft 404", &["Bulunamayan adreslerde gerçek 404 durum kodu döndürün."]);
            let leak = ["Traceback (most recent", "Stack trace:", "Fatal error:", "Whoops\\Exception", "at Object.<anonymous>", "Exception in thread"].iter().any(|s| b.contains(s));
            add(f, "back", "high", Some(!leak), "Hata ayrıntısı sızıntısı", "Hata sayfasında yığın izi görünüyor.", "CWE-209", &["Canlı ortamda debug modunu kapatın (`APP_DEBUG=false`, `DEBUG=False`, `NODE_ENV=production`)."]);
        }
    }
    let mut t = vec![];
    for _ in 0..5 { let s = Instant::now(); if get(&c, base.clone()).await.is_some() { t.push(s.elapsed().as_millis().saturating_sub(150)); } }
    t.sort();
    if let (Some(&mid), Some(&max)) = (t.get(t.len() / 2), t.last()) {
        add(f, "back", "med", if max < 1500 { Some(true) } else { None }, "Yanıt süresi tutarlılığı", format!("{} istekte ortanca {mid} ms, en yavaş {max} ms.", t.len()), "Performans", &["Yavaş sorguları profilleyin, sayfa/veri önbelleği ekleyin."]);
    }
}

// Mobil uyum ve tasarım: HTML + aynı alandaki CSS dosyalarının statik incelemesi
pub async fn design(base: &Url, html: &str, f: &mut Vec<Finding>) {
    let (mut css, links, vp, imgs, tables) = {
        let d = Html::parse_document(html);
        let mut css: String = d.select(&sel("style")).flat_map(|e| e.text()).collect();
        for e in d.select(&sel("[style]")) { css.push_str(&format!("\ni{{{}}}", e.value().attr("style").unwrap_or(""))); }
        let links: Vec<Url> = d.select(&sel("link[rel=stylesheet][href]")).filter_map(|e| base.join(e.value().attr("href")?).ok()).filter(|u| u.host_str() == base.host_str()).take(10).collect();
        let vp = d.select(&sel("meta[name=viewport]")).next().and_then(|e| e.value().attr("content")).unwrap_or("").replace(' ', "");
        (css, links, vp, d.select(&sel("img:not([width]),img:not([height])")).count(), d.select(&sel("table")).count())
    };
    if let Some(c) = client() { for u in links { if let Some((200, b)) = get(&c, u).await { css.push('\n'); css.push_str(&b); } } }
    let low = css.to_lowercase();
    let decl: Vec<(&str, &str)> = low.split([';', '{', '}']).filter_map(|x| x.split_once(':')).map(|(k, v)| (k.trim(), v.trim())).collect();
    let px = |v: &str| v.split("px").next().filter(|_| v.contains("px")).and_then(|n| n.trim().parse::<f32>().ok());
    let wide = decl.iter().filter(|(k, v)| (*k == "width" || *k == "min-width") && px(v).map_or(false, |n| n > 420.0)).count();
    let tiny = decl.iter().filter(|(k, v)| *k == "font-size" && px(v).map_or(false, |n| n < 12.0)).count();
    let important = low.matches("!important").count();
    add(f, "ux", "high", Some(!(vp.contains("user-scalable=no") || vp.contains("maximum-scale=1"))), "Yakınlaştırma engeli", "Viewport ayarı kullanıcının yakınlaştırmasını kısıtlıyor.", "WCAG 1.4.4", &["`user-scalable=no` ve `maximum-scale` değerlerini kaldırın."]);
    add(f, "ux", "high", if low.contains("@media") || low.contains("@container") { Some(true) } else { None }, "Duyarlı kırılım noktaları", "İncelenen CSS'te `@media` kuralı yok.", "Responsive tasarım", &["Mobil öncelikli yazıp `@media (min-width: 768px)` ile genişletin."]);
    add(f, "ux", "med", if wide == 0 { Some(true) } else { None }, "Sabit geniş ölçüler", format!("{wide} kuralda 420px üstü sabit genişlik var; telefonda yatay kaydırma yapabilir (medya sorgusu içindekiler dahil)."), "WCAG 1.4.10", &["`width` yerine `max-width` ve `%`, `fr`, `clamp()` kullanın."]);
    add(f, "ux", "med", Some(tiny == 0), "Çok küçük yazı", format!("{tiny} kuralda yazı 12px altında."), "Okunabilirlik", &["Gövde metnini en az 16px, yardımcı metni en az 12px yapın (`rem` ile)."]);
    add(f, "ux", "med", Some(!(low.contains("outline:none") || low.contains("outline: none")) || low.contains(":focus-visible")), "Klavye odak göstergesi", "`outline: none` var ama `:focus-visible` yok.", "WCAG 2.4.7", &["`:focus-visible { outline: 3px solid; outline-offset: 2px }` ekleyin."]);
    add(f, "ux", "med", Some(imgs == 0), "Görsel boyutları (düzen kayması)", format!("{imgs} görselde `width`/`height` eksik."), "Core Web Vitals (CLS)", &["Her `img` için `width` ve `height` verin, CSS'te `height:auto` kullanın."]);
    add(f, "ux", "low", if tables == 0 || low.contains("overflow-x") { Some(true) } else { None }, "Mobilde tablolar", format!("{tables} tablo var, yatay kaydırma kabı görünmüyor."), "Responsive tasarım", &["Tabloyu `overflow-x:auto` olan bir kutuya alın."]);
    add(f, "ux", "low", if important < 30 { Some(true) } else { None }, "CSS bakımı", format!("{important} adet `!important`."), "Bakım kalitesi", &["Seçici özgüllüğünü sadeleştirin, `@layer` kullanın."]);
}
