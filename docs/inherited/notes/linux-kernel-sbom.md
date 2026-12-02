# Linux カーネルの SBOM の特徴と問題点

Linux の `make sbom`（KernelSbom）が出す SPDX 3.0.1 は、ファイル単位では詳しい。ビルドに関わったソースファイル、そのハッシュとライセンス、生成物を作ったコマンドまでがつながる。一方で、カーネル自体のパッケージには purl・CPE・供給者が無く、脆弱性スキャナにそのまま渡しても照合はほぼできない。独自の `@context` で、読めないツールもありうる。

この文書は、問題を**認識しておくための記録**である。bomsmith では直さない。調べた日は 2026-10-24。入手の経緯は `docs/notes/public-sboms.md`。

## 1. 調べたデータ

- Linux 本体にある `scripts/sbom/sbom.py`（KernelSbom、TNG Technology Consulting）。`make sbom` で、ビルドの後に動く。Python 3.10 以上だけを使う。
- main（2026-10-22 のコミット `734bef5`、7.3.0）を GitHub のミラーから取得し、`O=` で別のディレクトリにビルドした。
  - `tinyconfig`（i386、2分）
  - `x86_64_defconfig`（モジュールあり、23分）
- 公開済みの SBOM ファイルは見つからなかった（カーネルのビルドごとに作るもの）。
- 出力は SPDX 3.0.1 の JSON-LD 3文書。大きさは tinyconfig で計 5.6MB、x86_64_defconfig で計 33MB。

| 文書 | 内容（tinyconfig ／ x86_64_defconfig） |
| --- | --- |
| `sbom-source.spdx.json` | ビルドに使ったソースファイル（2,334 ／ 7,162 個）と、それぞれの宣言ライセンス |
| `sbom-build.spdx.json` | 途中の生成物（990 ／ 3,998 個）と、それを作ったコマンド（`build_Build` 956 ／ 3,942 個）、入出力の関係 |
| `sbom-output.spdx.json` | 最終の生成物（bzImage と .ko）、それぞれのパッケージ（1 ／ 13 個）、ビルド環境（環境変数）、`.config` のハッシュ |

## 2. 特徴（扱いやすい点）

- **ハッシュ**：すべてのファイルに SHA256 と gitoid（`software_contentIdentifier`）がある。
- **ライセンス**：ソースファイルに `SPDX-License-Identifier` 由来の宣言ライセンスがある（x86_64_defconfig で 7,162 個のうち 6,632 個）。
- **ビルドの来歴**：生成物ごとに、それを作ったコマンド（`build_Build`）と入力・出力（`hasInput`・`hasOutput`）がある。どのソースファイルがどの生成物に入ったかをたどれる。
- **構成の記録**：`.config` のハッシュと、ビルド時の環境変数（`ARCH`・`CC`・`KERNELRELEASE` など）がある。
- **版**：カーネルとモジュールのパッケージに版（`7.3.0`）がある。
- **Sbom の種類**：`software_sbomType` が `build`。

## 3. データの問題点

### 3.1 カーネル自体の識別子が無い

- パッケージ「Linux Kernel (bzImage)」と各モジュール（`efivarfs.ko` など）には、purl・CPE・供給者が無い。
- 作成者は `SoftwareAgent`「KernelSbom」だけで、組織・人は無い。
- **影響**：脆弱性スキャナは CPE（`linux:linux_kernel`）や purl で照合するので、このままではカーネルの CVE を照合できない。check の NTIA・CISA の指摘は、ほぼこれらのパッケージ（x86_64_defconfig で 13 個）と、文書の作成者・ツール名に関するもの。

### 3.2 独自の `@context`

- `@context` が、公式のコンテキストに接頭辞の対応（`{"s": "urn:spdx.dev:<UUID>/source/", "b": …, "o": …, "p": …}`）を足した配列になっている。spdxId は `s:8` のような短い形で書かれる。
- **影響**：公式のコンテキスト（文字列1つ）だけを受け付けるツールでは読めないことがある。生成器の文書も、使う前にコンテキストを展開する必要がありうると書いている。

### 3.3 文書の間で共有する要素

- 3文書がそれぞれ、共有する作成者（`p:0`）を、自分の空白ノードの作成情報（`_:creationinfo`）付きで書いている。
- **影響**：文書をまとめて読むと、1つの要素に作成情報が3つ付く。SPDX 3 の作成情報は要素に1つなので、まとめ方によっては誤りになる（bomsmith でも直した、5 節）。

### 3.4 ハッシュの無いファイル

- ソースツリーとオブジェクトツリーのディレクトリが、ハッシュの無い `software_File`（`software_fileKind` = directory）として書かれている。
- **影響**：SPDX 2.3 はファイルにチェックサムを必須とするので、そのまま SPDX 2.3 に移すと誤りになる。

### 3.5 ライセンスの書き方

- ソースのライセンスには、SPDX のライセンス一覧で非推奨の ID（`GPL-2.0`、`GPL-2.0+`、`LGPL-2.1+` など）や、`GPL-2.0 or MIT` のような小文字の演算子が、カーネルのソースの書き方のとおりに入っている。
- SPDX 3.0.1 では演算子はすべて大文字かすべて小文字（`or` も可）なので、小文字の演算子は正しい。SPDX 2.3 では演算子は大文字であるべき（should）とされ、非推奨の ID も警告の対象になる。
- **影響**：ライセンス式を SPDX 2.3 の規則で検査するツールや、非推奨の ID を受け付けない SCA では、警告や誤りになる。

### 3.6 gitoid の書き方

- ファイルの `software_contentIdentifier`（種類 `gitoid`）の値が、16進数だけ（`2f019b14…`）になっている。SPDX 3.0.1 の ContentIdentifierType の `gitoid` は IANA の gitoid URI スキーム（`gitoid:blob:sha1:<16進数>`）を指しているので、その形で書くべきもの（2026-10-25 に確認）。
- **影響**：gitoid の形式を検査するツールでは誤りになる。bomsmith はコアパックの `ContentIdentifierFormat` で誤りにする（x86_64_defconfig で約1万件、tinyconfig で約2,800件）。値をハッシュとして使うツールには影響しない。

### 3.7 大きさの偏り

- `sbom-build.spdx.json` が全体の大部分を占める（x86_64_defconfig で 33MB のうち 28MB）。ビルドのコマンドごとに `build_Build` が1つあり、入力の数は合計で約200万（1つのビルドで最大 1,076）。
- **影響**：ビルドの来歴を使わないツールにとっては重いだけ。SPDX 2.3 には Build が無いので、変換すると落ちる（bomsmith では、この量のロスで出力が 505MB になった。5 節）。

## 4. スキャナ・SCA に入れるときに問題になりそうな点

| 項目 | 予想される影響 |
| --- | --- |
| 形式 | SPDX 3.0.1 で、独自の `@context`。読めるツールが少なく、読めるツールでもコンテキストの展開が要ることがある |
| カーネルの照合 | purl・CPE が無いので、カーネルの CVE はそのままでは出ない。版はあるので、CPE を補えば照合できる |
| VEX の根拠 | ビルドに関わったファイルの一覧があるので、使っていないソースの CVE を「影響なし」とする分析に使える（推測。生成器の文書が、ビルドに関わったソースファイルを記述すると述べているため） |
| ライセンス | ファイル単位の宣言ライセンスがあるので、ライセンスの分析には使いやすい。非推奨の ID は読み替えが要る |
| 変換 | SPDX 2.3・CycloneDX にはビルドの来歴が無いので、変換すると大部分が落ちる |

## 5. bomsmith での結果

- 独自の `@context` は、そのまま読めた。
- 全コマンドが成功し、変換の出力はすべて validate を通る（直した後）。ただし 2026-10-25 に gitoid の形式の検査を加えてからは、入力と出力が `ContentIdentifierFormat` で誤りになる（3.6。データの問題）。x86_64_defconfig で validate 2.0秒・122MB、check 3.0秒・365MB、変換は 1.3〜1.7秒・100〜160MB。
- この入力で見つかった bomsmith の問題（直した）：
  - 共有する要素に作成情報が3つ付き、`shacl/MaxCount` の誤りになった。別のファイルですでに書かれた要素は、最初の作成情報を保つようにした。
  - 小文字の演算子（`GPL-2.0 or MIT`）を、コアパックがライセンス式の誤りとしていた。SPDX 3.0.1 の規則（演算子はすべて大文字かすべて小文字）でグラフを検査するようにした（`--license-case` で切り替えられる。`docs/formats.md` §4.2）。SPDX 2 の入力には警告 `spdx2/license-expression` を出し、SPDX 2.3・CycloneDX への書き出しでは演算子を大文字にする。
  - SPDX 2.3 への変換で、ビルドの `hasInput` の終点ごとにロスの注釈を作り、出力が 505MB（入力 33MB）になった。起点が書けない関係は関係ごとに1つのロスにした（12MB）。
  - ハッシュの無いファイルを SPDX 2.3 に書くと誤りになった。目的 `FILE`（ディレクトリは `OTHER`）のパッケージとして書くようにした。
- 直さないもの：カーネルへの purl・CPE・供給者の付与、非推奨のライセンス ID の読み替え。

## 出典

- [Linux カーネルの文書「KernelSbom」](https://docs.kernel.org/_sources/tools/sbom/sbom.rst.txt)
- [torvalds/linux](https://github.com/torvalds/linux)（`scripts/sbom`、main のコミット `734bef5`）
- [Phoronix「SPDX SBOM Generation Tool Proposed For The Linux Kernel」（2026-01-19）](https://www.phoronix.com/news/SPDX-SBOM-Gen-Tool-Linux)
