# Fissionfield v2.4.91.106

- Core ve Assembly Canvas yakınlaştırma çizimleri ortak LOD önbelleği ve `QPixmap` damga çizimiyle hızlandırıldı. Çoklu pin vurgusu (`CorePinHighlightOverlay`) büyük korlarda akıcı çalışır.
- Açılır menü (`QMenu`) köşelerindeki arka plan taşması saydam yüzeyle (`border-radius: 8px`) giderildi. Sağ tık menüleri sadeleştirildi ve yinelenen demet başlığı düzeltildi.
- Analiz Çıktıları lineer/log eksen geçişi hızlandırıldı. Dairesel demet önizlemesi anahtar düğmeli görünüme taşındı.
- Telemetri yönetim konsolu açık ve koyu tema destekli yeni arayüzle yenilendi. Sunucu güvenlik sıkılaştırması, istemci hız sınırı, CSP ve Türkçe yerel ayar (`tr_TR.UTF-8`) düzeltmeleri eklendi.
- Çakışan `CodeEditor.keyPressEvent` tanımı birleştirildi ve kullanılmayan eski yedek dosyalarla ölü kod yolları temizlendi.

## Giriş yapmadan güncelleme

WSL veya Linux terminalinde, açık çalışmalarınızı kaydedip Fissionfield'ı kapatın. Uygulamayı silmeniz gerekmez. Resmî kurucu kullanıldıysa aşağıdaki komut kurulum dizinini bulur. Elle indirdiyseniz komutu AppImage'ın bulunduğu klasörde çalıştırın.

```bash
(
  u=$(mktemp) || exit 1
  trap 'rm -f "$u"' EXIT
  curl -fsSL https://raw.githubusercontent.com/bkbariskucuk/fissionfield/v2.4.91.106/tools/fissionfield-update.py -o "$u" &&
  echo "00da0bdb1798ac8574ae9788176371102640edce9471d5b256e9103cfbb167dd  $u" | sha256sum -c - &&
  python3 -I "$u"
)
```

Birden çok kurulum varsa veya dosyanın adı değişmişse son Python komutuna `"/tam/yol/Fissionfield.AppImage"` ekleyin. `--check` seçeneği yalnızca sürümü denetler. Komutun adresi, güncelleyici betiğinin sabit sürümünü gösterir. Betik her çalıştırmada GitHub'daki en son kararlı paketi seçer. Python 3.8 veya üstü ve internet bağlantısı gerekir. `sudo` kullanmayın.

Güncelleyici, tanınan Fissionfield ve Serpent Studio x86-64 AppImage kurulumlarını destekler. `zsync` varsa değişen blokları almayı dener. Gerekirse tam paketi indirir. `--delta-only` tam indirmeyi engeller. Dosyanın boyutu ve SHA-256 özeti GitHub kaydıyla karşılaştırılır. Önceki uygulama aynı klasörde `.previous-…` uzantısıyla yedeklenir. Yeni paket aynı yola kurulur. Çalışma klasörleri ve ayarlar korunur. Yedek ve yeni paket için yeterli boş alan gerekir. Geri dönmek için uygulamayı kapatıp yedek dosyayı önceki uygulama adıyla geri kopyalayın.

WSL'de sorun sürerse uygulama klasöründe `./Fissionfield.AppImage --check-wsl-identity` çalıştırın. Dosya adı farklıysa kendi dosyanızı kullanın. `WSL-OK-NATIVE` doğrudan Windows sorgusunun, `WSL-OK-PS` PowerShell yedeğinin başarılı olduğunu gösterir. Bu komut hesabı veya kotayı denetlemez. Destek ekibine yalnızca durum kodunu iletin. Windows programlarının WSL'den çalıştırılabilmesi gerekir. Kota doluysa yöneticiniz eski cihaz kaydını sizinle doğrulayıp kaldırabilir.

