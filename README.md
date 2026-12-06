# Fissionfield

Serpent 2 için kor modelleme, etkileşimli geometri görselleştirme ve simülasyon analizi.

[Son sürümü indir](https://github.com/bkbariskucuk/fissionfield/releases/latest) · Linux x86_64 · AppImage

## Giriş yapmadan güncelleme

WSL veya Linux terminalinde, açık çalışmalarınızı kaydedip Fissionfield'ı kapatın. Uygulamayı silmeniz gerekmez. Resmî kurucu kullanıldıysa aşağıdaki komut kurulum dizinini bulur. Elle indirdiyseniz komutu AppImage'ın bulunduğu klasörde çalıştırın.

```bash
(
  u=$(mktemp) || exit 1
  trap 'rm -f "$u"' EXIT
  curl -fsSL https://raw.githubusercontent.com/bkbariskucuk/fissionfield/v2.4.86.101/tools/fissionfield-update.py -o "$u" &&
  echo "00da0bdb1798ac8574ae9788176371102640edce9471d5b256e9103cfbb167dd  $u" | sha256sum -c - &&
  python3 -I "$u"
)
```

Birden çok kurulum varsa veya dosyanın adı değişmişse son Python komutuna `"/tam/yol/Fissionfield.AppImage"` ekleyin. `--check` seçeneği yalnızca sürümü denetler. Komutun adresi, güncelleyici betiğinin sabit sürümünü gösterir. Betik her çalıştırmada GitHub'daki en son kararlı paketi seçer. Python 3.8 veya üstü ve internet bağlantısı gerekir. `sudo` kullanmayın.

Güncelleyici, tanınan Fissionfield ve Serpent Studio x86-64 AppImage kurulumlarını destekler. `zsync` varsa değişen blokları almayı dener. Gerekirse tam paketi indirir. `--delta-only` tam indirmeyi engeller. Dosyanın boyutu ve SHA-256 özeti GitHub kaydıyla karşılaştırılır. Önceki uygulama aynı klasörde `.previous-…` uzantısıyla yedeklenir. Yeni paket aynı yola kurulur. Çalışma klasörleri ve ayarlar korunur. Yedek ve yeni paket için yeterli boş alan gerekir. Geri dönmek için uygulamayı kapatıp yedek dosyayı önceki uygulama adıyla geri kopyalayın.

WSL'de sorun sürerse uygulama klasöründe `./Fissionfield.AppImage --check-wsl-identity` çalıştırın. Dosya adı farklıysa kendi dosyanızı kullanın. `WSL-OK-NATIVE` doğrudan Windows sorgusunun, `WSL-OK-PS` PowerShell yedeğinin başarılı olduğunu gösterir. Bu komut hesabı veya kotayı denetlemez. Destek ekibine yalnızca durum kodunu iletin. Windows programlarının WSL'den çalıştırılabilmesi gerekir. Kota doluysa yöneticiniz eski cihaz kaydını sizinle doğrulayıp kaldırabilir.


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
