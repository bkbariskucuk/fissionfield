<picture>
  <source media="(max-width: 900px)" srcset="docs/assets/fissionfield-navy-compact.svg">
  <img src="docs/assets/fissionfield-navy.svg" width="960" alt="Fissionfield · Kare ve altıgen demetlerin üstten görünümü">
</picture>

[AppImage indir](https://github.com/bkbariskucuk/fissionfield/releases/latest/download/Fissionfield.AppImage) · [Sürüm notları](https://github.com/bkbariskucuk/fissionfield/releases/latest)

<a name="kubuntu--linux-kurulumu"></a>
<a name="giriş-yapmadan-güncelleme"></a>

## Kurulum ve güncelleme

**Linux veya WSL terminalinde aynı komutu kullanın.** İlk kullanımda Fissionfield kurulur ve uygulama menüsüne eklenir. Mevcut Fissionfield veya Serpent Studio AppImage’ı bulunursa aynı yerde güncellenir. Giriş yapmanız gerekmez.

Uygulama açıksa çalışmanızı kaydedip kapatın. **AppImage’ı elle indirdiyseniz terminali dosyanın bulunduğu klasörde açın.**

```bash
(
  repo=https://raw.githubusercontent.com/bkbariskucuk/fissionfield
  rev=6b5b4b6cabda2ad0ec2bae8239515ddd4a844134
  sha=c78a39867e4fd7a2f104211b82ef357b58c820ec8108d9c99a07b0b9c92c6c9c
  tmp=$(mktemp) || exit 1
  trap 'rm -f "$tmp"' EXIT
  curl -fsSL "$repo/$rev/install.py" -o "$tmp" &&
  printf '%s  %s\n' "$sha" "$tmp" | sha256sum -c - &&
  python3 -I "$tmp"
)
```

Komut [son kararlı sürümü](https://github.com/bkbariskucuk/fissionfield/releases/latest) kullanır. Zaten güncelseniz dosyalarınız değişmez. Güncelleme sırasında eski uygulama yedeklenir, projeleriniz ve ayarlarınız korunur. İnternet bağlantısı, Python 3.8 veya üstü, `curl` ve `sha256sum` gerekir. `sudo` gerekmez.

<details>
<summary><strong>Komut hangi dosyayı günceller?</strong></summary>

Arama terminalin açık olduğu klasörü, `~/.local/bin`, `~/Applications` ve kurucunun Fissionfield ile Serpent Studio için kullandığı iki dizini kapsar. Varsayılan kurulum yolu `~/.local/share/fissionfield/application/Fissionfield.AppImage` olur. `XDG_DATA_HOME` ayarlıysa kurucu bu konumu esas alır.

- **Tek kopya bulunursa** güncelleyici dosyayı doğrular. Elle indirdiğiniz taşınabilir paket de kendi konumunda kalır.
- **Birden fazla kopya bulunursa** yollar listelenir ve işlem durur. Python satırının sonuna `"/tam/yol/uygulamam.AppImage"` ekleyerek hedefi seçin. Dosyanız aranan klasörlerin dışındaysa veya farklı adla tanınmıyorsa yolunu aynı şekilde belirtin.
- **Kopya bulunamazsa** ilk kurulum yapılır. Yalnızca arama ve sürüm denetimi yapmak için Python satırının sonuna `--check` ekleyin. Bu seçenek kurulum yapmaz.
- **İndirdiğiniz güncel paketi menüye eklemek için** Python satırının sonuna `--appimage "/tam/yol/Fissionfield.AppImage"` ekleyin. Bu seçenek açıkça kurulum yapar.

</details>

<details>
<summary><strong>İndirme, doğrulama ve yedekten dönme</strong></summary>

- Komuttaki `rev` denetlenmiş kurucuya aittir. Betik çalıştırılmadan önce SHA-256 özeti doğrulanır. Uygulama sürümü her çalıştırmada GitHub’dan belirlenir.
- Mevcut kurulum için `zsync` varsa önce değişen bloklar indirilir. Gerekirse tam pakete geçilir. Python satırında `--delta-only` tam indirmeyi engeller, `--full` doğrudan tam paketi indirir.
- Paketin boyutu ve SHA-256 özeti denetlenir. Yedek ve yeni paket için boş alan gerekir. Aynı klasördeki `.previous-…` uzantılı yedek yalnızca uygulama dosyasını içerir. Geri dönmek için uygulamayı kapatıp yedeği eski dosya adıyla geri kopyalayın.

</details>

<details>
<summary><strong>WSL’de güncellediğim halde giriş yapamıyorum</strong></summary>

Uygulamanın bulunduğu klasörde WSL terminalini açın. Dosyanın adı farklıysa komutta kendi dosya adınızı kullanın.

```bash
./Fissionfield.AppImage --check-wsl-identity
```

`WSL-OK-NATIVE` Windows kimliğinin doğrudan, `WSL-OK-PS` PowerShell üzerinden okunduğunu gösterir. Sorgu, WSL üzerinden Windows programlarının çalıştırılmasını gerektirir. Destek ekibine yalnızca durum kodunu iletin. Bu komut hesap kotasını denetlemez. Cihaz sınırına ulaştıysanız yöneticinizle eski cihaz kaydını kontrol edin.

</details>

## Özellikler

| Araç | Neler yapabilirsiniz? |
| --- | --- |
| **Model** | Serpent girdisini düzenleyin. Kor, demet ve yakıt çubuğu geometrisini kare veya altıgen kafeste inceleyin. |
| **Analiz** | Güç pik faktörü (PPF) haritalarını, akı ve yanma sonuçlarını inceleyin. Kayıtlı koşuları karşılaştırın. |
| **Katsayılar** | Hazır katsayıları seçin veya kendi `branch` ve `coef` kartlarınızı düzenleyin. |
| **Otomasyon** | Moderasyon taraması yapın, ölçüm belirsizliğini ve eğri uydurma sonuçlarını değerlendirin. |
| **Tasarım geçmişi ve termal hidrolik** | Tasarım sürümlerini karşılaştırın, kanal konumlarını eşleyin ve koşu geçmişini inceleyin. |

## Gereksinimler ve hesap erişimi

- **Uygulama** Linux x86-64 ve glibc 2.31 veya üstünde çalışır. AppImage kendi Python ortamını içerir. WSL’de arayüzü açmak için grafik desteği gerekir.
- **Simülasyon** için Serpent 2 ve modelinizin kullandığı nükleer veri kütüphaneleri gerekir. Bunlar ayrı kurulur.
- **İlk girişte** yöneticinizin verdiği hesap bilgilerini kullanın. Cihaz değişikliği ve hesap erişimi için yöneticinize başvurun.

## İndirme doğrulaması

Kurucu ve güncelleyici paketi otomatik doğrular. Elle indirdiyseniz aynı sürümün `SHA256SUMS.txt` ve `Fissionfield.AppImage` dosyalarını aynı klasöre koyun. Bu klasörde aşağıdaki komutu çalıştırın.

```bash
grep -E ' [* ]Fissionfield[.]AppImage$' SHA256SUMS.txt | sha256sum -c -
```

## Lisans

Fissionfield bağımsız olarak geliştirilir. Tüm hakları saklıdır. Serpent, VTT Technical Research Centre of Finland tarafından geliştirilir ve kendi lisans koşullarına tabidir.
