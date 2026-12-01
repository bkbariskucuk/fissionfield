# Fissionfield v2.4.83.98 — TH Demet Stüdyosu ve Açık Beta

- **TH Demet Stüdyosu yenilendi:** 1. aşama ID atama yan paneli ve 2. aşama malzeme tanımlama ekranı ortak kart yapısıyla sadeleştirildi. Grup arama, aile filtre çipleri, kanvasla eşleşen renk noktaları, öncelik sıralı ve anlamsal rozetli malzeme kartları, bölümlü harita araç çubuğu, okunaklı hata/uyarı sayacı ve tam açık/koyu tema uyumu eklendi.
- **TH kuplaj doğruluğu ve ayrıştırıcı düzeltmeleri:** `mat moder` gibi malzeme adlarının `therm` referansıyla çakışması giderildi; `det ... du` evren referanslarının bölünmüş TH varyantlarına genişletilmesi, `dr void` desteği, malzeme kopyalama izolasyonu, çok satırlı `set iter` (`N_MAT` genişlemesi), enterpolasyonlu `therm`/`thermstoch` klonlama ve kontrol çubuğu banka ayrımı tamamlandı; eksenel çubuk uyarı gürültüsü temizlendi.
- **Yüksek hassasiyetli adım ve etkileşimli tanı düzeltmeleri:** `Create TH state` oluştururken kor ve pin adımları 10 ondalık basamağa kadar korunur. Tanı panelinde tanımsız `moder`/`therm`, eksik malzeme sıcaklığı (`tmp`), hatalı kart boşluğu ve yinelenen semboller için kullanıcı onaylı hızlı düzeltme önerileri (önce/sonra önizlemeli) sunulur; diskteki kaynak dosyalar değiştirilmez.
- **Ana panel adlandırma eşleşmesi:** Ana paneldeki özel demet adları TH kuplajına taşınır; yakıt iskeleti aynı olan farklı çubuklu konumlar tek demet tipinde kalır.

Fissionfield v2 açık beta özellikleri korunur:

- **Analiz Çıktıları**, kanvas çerçeve/hizalama ve performans iyileştirmeleri, etkileşimli uygulama rehberi.
- **Telemetry**, **Gizlilik Tercihleri** (varsayılan kapalı) ve Türkçe/İngilizce **Kullanıcı Sözleşmesi**.

[Kurulum ve sistem gereksinimleri](https://github.com/bkbariskucuk/fissionfield#kubuntu--linux-kurulumu) · Linux x86_64 · GLIBC 2.31
