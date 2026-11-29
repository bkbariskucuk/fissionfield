# Fissionfield

Serpent 2 için kor modelleme, etkileşimli geometri görselleştirme ve simülasyon analizi.

[Son sürümü indir](https://github.com/bkbariskucuk/fissionfield/releases/latest) · Linux x86_64 · AppImage

## Kubuntu / Linux kurulumu

Kurucu, yayımlanmış AppImage dosyasını indirir, SHA-256 özetini doğrular ve Fissionfield’ı uygulama menüsüne ekler. Proje dosyaları ve ayarlar korunur. Kurucuyu çalıştırmak için Python 3 yeterlidir. Yönetici yetkisi gerekmez.

```bash
curl -fL -o /tmp/fissionfield-install.py \
  https://raw.githubusercontent.com/bkbariskucuk/fissionfield/main/install.py
python3 /tmp/fissionfield-install.py
```

Kurulan paket `~/.local/share/fissionfield/application/` altında yer alır. Önceden indirdiğiniz resmî AppImage dosyasını kullanmak için ikinci komuta `--appimage /dosyanın/yolu/Fissionfield.AppImage` ekleyebilirsiniz. AppImage dosyasını doğrudan çalıştırmak için dosyaya çalıştırma izni verin.

## Özellikler

| Çalışma alanı | İşlevler |
| --- | --- |
| Model | Serpent girdilerini düzenleme ve doğrulama. Kare ve altıgen kafeslerde kor, yakıt demeti ve yakıt çubuğu görünümleri. |
| Analiz | Güç pik faktörü (PPF) haritaları, akı ve yanma çıktıları, kayıtlı koşumların karşılaştırılması. |
| Otomasyon | Moderasyon taraması, ölçüm belirsizliği, eğri uydurma ve moderatör sıcaklık katsayısı (MTC) sonuçları. |
| Tasarım Geçmişi ve Termal Hidrolik | Tasarım sürümlerini karşılaştırma, konum ve kanal eşleme, malzeme durumu yönetimi. |

## Gereksinimler ve hesap erişimi

- **Platform** Linux x86_64, GLIBC 2.31 veya üstü. AppImage, ayrı bir Python veya Conda kurulumu olmadan çalışır.
- **Hesaplama** Simülasyon çalıştırmak için Serpent 2 ve modelin gerektirdiği nükleer veri kütüphanelerini ayrıca kurun.
- **Giriş** İlk girişte yöneticinizin verdiği hesap bilgilerini kullanın. Cihaz değişikliği ve erişim için yöneticinizle iletişime geçin.

## İndirme doğrulaması

Sürümle birlikte sunulan `SHA256SUMS.txt` dosyasını indirip paketle aynı dizinde doğrulayabilirsiniz.

```bash
sha256sum -c SHA256SUMS.txt
```

## Lisans

Fissionfield’ın tüm hakları saklıdır. Serpent, VTT Technical Research Centre of Finland tarafından geliştirilir ve kendi lisans koşullarına tabidir. Fissionfield bağımsız olarak geliştirilir.
