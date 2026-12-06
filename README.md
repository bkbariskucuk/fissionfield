<picture>
  <source media="(max-width: 600px)" srcset="docs/assets/fissionfield-compact.svg">
  <img src="docs/assets/fissionfield.svg" width="960" alt="Fissionfield · Serpent 2 için kor modelleme ve simülasyon analizi">
</picture>

**[İlk kurulum](#kubuntu--linux-kurulumu)** &nbsp;·&nbsp; **[Güncelleme](#giriş-yapmadan-güncelleme)** &nbsp;·&nbsp; [AppImage indir](https://github.com/bkbariskucuk/fissionfield/releases/latest/download/Fissionfield.AppImage) &nbsp;·&nbsp; [Sürüm notları](https://github.com/bkbariskucuk/fissionfield/releases/latest)

## Kubuntu / Linux kurulumu

**İlk kez kullanıyorsanız** bu bloğu terminale yapıştırın. Kurucu en son kararlı AppImage’ı doğrular ve Fissionfield’ı uygulama menüsüne ekler. WSL kullanıyorsanız komutu Linux terminalinde çalıştırın.

```bash
(
  src=https://raw.githubusercontent.com/bkbariskucuk/fissionfield/v2.4.86.101
  sha=4ed0e82b79ef85cdb4a25b186d13d46f721d069b4e4e862d31791330886c5aea
  tmp=$(mktemp) || exit 1
  trap 'rm -f "$tmp"' EXIT
  curl -fsSL "$src/install.py" -o "$tmp" &&
  printf '%s  %s\n' "$sha" "$tmp" | sha256sum -c - &&
  python3 -I "$tmp"
)
```

## Giriş yapmadan güncelleme

**Fissionfield veya Serpent Studio zaten kuruluysa** çalışmanızı kaydedip uygulamayı kapatın. Bu komut eski uygulamayı yedekler ve son kararlı sürümü aynı yere kurar. Projeleriniz ve ayarlarınız korunur. AppImage’ı elle indirdiyseniz terminali dosyanın bulunduğu klasörde açın.

```bash
(
  src=https://raw.githubusercontent.com/bkbariskucuk/fissionfield/v2.4.86.101
  sha=00da0bdb1798ac8574ae9788176371102640edce9471d5b256e9103cfbb167dd
  tmp=$(mktemp) || exit 1
  trap 'rm -f "$tmp"' EXIT
  curl -fsSL "$src/tools/fissionfield-update.py" -o "$tmp" &&
  printf '%s  %s\n' "$sha" "$tmp" | sha256sum -c - &&
  python3 -I "$tmp"
)
```

Her iki komut için internet bağlantısı, Python 3.8 veya üstü, `curl` ve `sha256sum` gerekir. `sudo` gerekmez. Komutlardaki sürüm numarası doğrulanan betiğe aittir. Kurulacak uygulama [en son kararlı sürümdür](https://github.com/bkbariskucuk/fissionfield/releases/latest).

<details>
<summary><strong>AppImage dosyam başka bir klasörde veya farklı bir adla kayıtlı</strong></summary>

Kurucunun varsayılan dizini `~/.local/share/fissionfield/application/` olur. Güncelleyici bu dizini ve eski Serpent Studio kurulum dizinini tanır. Dosyanın adı değiştiyse veya birden fazla kopya varsa güncelleme bloğundaki Python satırını `python3 -I "$tmp" "/tam/yol/uygulamam.AppImage"` olarak değiştirin.

İlk kurulumda daha önce indirdiğiniz güncel resmî paketi kullanmak için kurulum bloğundaki Python satırına `--appimage "/tam/yol/Fissionfield.AppImage"` ekleyin. Kurmadan çalıştırmak isterseniz dosyanın bulunduğu klasörde `chmod +x Fissionfield.AppImage && ./Fissionfield.AppImage` çalıştırın.

</details>

<details>
<summary><strong>Güncellemeyi denetleme, indirme ve yedekten dönme</strong></summary>

- **Yalnızca denetlemek için** güncelleme bloğundaki Python satırının sonuna `--check` ekleyin. Dosyalar değişmez.
- **İndirme sırasında** `zsync` kuruluysa önce değişen bloklar alınmaya çalışılır. Gerekirse tam paket indirilir. `--delta-only` tam indirmeyi engeller, `--full` doğrudan tam paketi indirir.
- **Kurulum öncesinde** paketin boyutu ve SHA-256 özeti doğrulanır. Hem yeni paket hem de eski uygulamanın yedeği için boş alan gerekir.
- **Geri dönmek için** uygulamayı kapatın. Aynı klasördeki `.previous-…` ile biten yedeği eski uygulama adıyla geri kopyalayın. Bu yedek yalnızca AppImage’ı içerir.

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
