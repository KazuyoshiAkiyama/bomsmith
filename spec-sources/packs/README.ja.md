# 規則パック

[English](README.md)

規則パックは、`bomsmith check --pack ID` が SBOM に適用する SHACL の規則の集まりである。bomsmith は、SPDX 2.3 と CycloneDX を SPDX 3.0.1 に変換してから規則を適用する。パックはプログラムに組み込まれている。

| ID | ディレクトリ | 規則 |
| --- | --- | --- |
| `core` | `core/` | SPDX 3.0.1 のモデルでは表せないチェック |
| `ntia` | `ntia/` | NTIA Minimum Elements（2021）のデータフィールド |
| `cisa` | `cisa/` | CISA 2026 Minimum Elements のデータフィールド |
| `cisa-vex` | `cisa-vex/` | CISA Minimum Requirements for VEX（2023）の文書と記述の要素 |
| `bsi-tr-03183-2` | `bsi/` | BSI TR-03183-2 2.1.0 の必須フィールド（5.2.1節と5.2.2節） |
| `blackduck` | `blackduck/` | Black Duck SCA での SBOM の取り込み |
| `mend` | `mend/` | Mend での SBOM の取り込み |
| `gitlab` | `gitlab/` | GitLab での SBOM の取り込み |
| `checkmarx` | `checkmarx/` | Checkmarx One SCA での SBOM の取り込み |
| `snyk` | `snyk/` | Snyk での SBOM の取り込み |

パック `spdx-3.0.1` は、公式のモデル `spec-sources/spdx-model.ttl` から作られている。`lib/` には、パックから利用できる制約コンポーネントとシェイプがある。自分のパックを追加する方法は、[規則パックの書き方](../../docs/ja/custom-packs.md)に示す。

標準のためのパックは草案である。その標準に詳しい人のレビューは、まだ受けていない。これらのパックのバージョンは、標準の年またはバージョンで始まる。

製品のパックは、製品の公開ドキュメントに書かれた条件を規則にしたものである。bomsmith を実際の製品でテストしたことはない。パックのバージョンは、ドキュメントを読んだ日付である。製品が読む Package URL のタイプは、`sets/` のリストに示す。

それぞれの規則には変わらない IRI があり、`bomsmith check` の報告はこの IRI を示す。Turtle ファイルでは、標準または製品に基づく規則から、その出典へのリンクもある。
