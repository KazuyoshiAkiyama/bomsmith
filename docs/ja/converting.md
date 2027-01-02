# convert と restore が値を保つ方法

[English](../converting.md)

`bomsmith convert` は SBOM を別の形式で書く。この出力と損失リストから、`bomsmith restore` が入力を復元する。この文書は、入力の値を出力のどこに書くか、どの値を損失とするか、編集した出力を `restore` がどう扱うかを規定する。コマンドラインは、[SBOM の変換](usage.md#sbom-の変換)と[入力の復元](usage.md#入力の復元)にある。

## 値を書く場所

入力の値は、出力の中の同じ意味の場所、出力の中の注記、損失リストのどれかに書かれる。ただし、`NOASSERTION` の一部などは、逆変換が自動で書くため、どこにも書かれない。SPDX 2.3 の各フィールドを書く場所は、[変換規則](conversion-rules.md)にある。

### 1つのパッケージの出力

この文書の例は、次の SPDX 2.3 の入力を使用する。この入力では、`shop` が `log` に依存している。また、SPDX 2.3 が定義していないフィールド `vendorNote` がある。

```json
{
  "spdxVersion": "SPDX-2.3",
  "dataLicense": "CC0-1.0",
  "SPDXID": "SPDXRef-DOCUMENT",
  "name": "shop",
  "documentNamespace": "https://example.org/shop",
  "creationInfo": {"created": "2026-01-01T00:00:00Z", "creators": ["Tool: scanner-1.0"]},
  "packages": [
    {
      "SPDXID": "SPDXRef-shop",
      "name": "shop",
      "versionInfo": "1.0",
      "downloadLocation": "NOASSERTION",
      "filesAnalyzed": false
    },
    {
      "SPDXID": "SPDXRef-log",
      "name": "log",
      "versionInfo": "2.0",
      "downloadLocation": "https://example.org/log-2.0.tgz",
      "filesAnalyzed": false,
      "licenseDeclared": "MIT",
      "packageFileName": "log-2.0.tgz",
      "primaryPackagePurpose": "library",
      "vendorNote": "approved"
    }
  ],
  "relationships": [
    {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-shop"},
    {"spdxElementId": "SPDXRef-log", "relationshipType": "DEPENDENCY_OF", "relatedSpdxElement": "SPDXRef-shop"}
  ]
}
```

SPDX 3.0.1 は、パッケージのフィールドの一部を独立した要素として書く。破線の四角は、ボタンが示すファイルの中では独立した要素でないもの、太い線の四角はルート要素である。

**入力**

![入力](../assets/figures/convert-package-input.svg)

入力には2つのパッケージがある。このうち `log` には、ファイル名、ライセンス、`vendorNote` のフィールドがある。なお、図の依存関係は SPDX 3.0.1 での向きで示している。

**出力**

![出力](../assets/figures/convert-package-output.svg)

出力には、ファイルとライセンス式が要素としてあり、それぞれに `log` からの関係がある。ただし、`vendorNote` を書く場所はない。

**損失リスト**

![損失リスト](../assets/figures/convert-package-losses.svg)

損失リストには、`vendorNote` と、それが属するパッケージがある。このほかに `primaryPackagePurpose` の表記もあるが、図では省略している。

### SPDX 3.0.1 での場所

| 入力の値 | 出力の中の場所 |
| --- | --- |
| `versionInfo` | パッケージの `software_packageVersion` |
| `packageFileName` | `software_File`。パッケージからの関係 `hasDistributionArtifact` が付く |
| `licenseDeclared` | `simplelicensing_LicenseExpression`。パッケージからの関係 `hasDeclaredLicense` が付く |
| `log` から `shop` への `DEPENDENCY_OF` | `shop` から `log` への `dependsOn`。元の種類と向きは、関係の拡張に注記する。 |
| `downloadLocation` の `NOASSERTION` | 場所はない。SPDX 2.3 へ戻す変換は、ダウンロード元のないパッケージに `NOASSERTION` を書く。 |
| 値が `library` の `primaryPackagePurpose` | `software_primaryPurpose`。SPDX 2.3 の定義は `LIBRARY` であるため、元の表記は損失リストに書く。 |
| `vendorNote` | 損失リストだけ |

## 損失とする値

`REPORT` と損失リストは数える対象が違うため、損失の数が異なる。

| ファイル | 数える対象 | 例での損失の数 |
| --- | --- | --- |
| `REPORT` | 出力に入力のとおりには残らない値 | 5 |
| 損失リストの `summary.total` | 逆変換で戻らない値 | 2 |

例の `REPORT` には、`downloadLocation` の `NOASSERTION` と、2つのパッケージの `filesAnalyzed` もある。逆変換が同じ値を書くため、損失リストはこれらを数えない。ただし、入力によって結果は異なる。例えば、`log` の `filesAnalyzed` の値が `true` の場合は、損失リストに書かれる。

`--fail-on-loss` は、損失リストの数で判定するため、例の入力では終了コード3で終わる。表記を修正して `vendorNote` を削除すると、終了コードは0になる。

## restore の動作

`restore` は、出力と損失リストだけを読み込む。そのため、入力がなくても復元できる。

### 復元の手順

**`convert`**

![convert](../assets/figures/convert-files-convert.svg)

`--loss-list` を付けた `convert` は、`OUTPUT` と `LOSSES` を書く。この2つのファイルは一緒に保管する。

**`restore`**

![restore](../assets/figures/convert-files-restore.svg)

`restore` は、`OUTPUT` を元の形式へ変換してから、`LOSSES` の値をそれぞれの場所に書く。これにより、`RESTORED` の内容は `INPUT` と同じになる。

**編集後の `restore`**

![編集後の restore](../assets/figures/convert-files-edited.svg)

`RESTORED` には、`INPUT` の形式に場所がある編集と、`LOSSES` の値のうち場所が合うものがある。

`restore` は、復元した内容のダイジェストを、損失リストにあるダイジェストと比較する。一致すると、報告の `givesInputBack` が `true` になる。その場合も、配列の要素の順序は入力と異なることがある。このような違いは、[損失リストと復元](loss-list.md#保証)にすべて示す。

### 編集した出力

`OUTPUT` が損失リストの示すファイルと異なる場合、`restore` は警告を表示する。編集した内容は損失リストより優先され、損失リストの値のうち場所が合わなくなったものは、報告の `notApplied` に示す。入力の形式に場所がない編集は `RESTORED` に残らない。この場合、`restore` は2つ目の警告を表示し、元に戻らなかった値を `lostEdits` に示す。削除した値を `restore` が元に戻した場合も、その値を示す。`givesInputBack` は、`RESTORED` の内容が入力と同じかどうかを示す値であり、編集が残ったかどうかは示さない。

| 出力の編集 | `RESTORED` の内容 | `notApplied` | `lostEdits` の値の数 | `givesInputBack` |
| --- | --- | --- | --- | --- |
| `log` の `software_packageVersion` を `2.1` にした | `versionInfo` は `2.1` になり、`vendorNote` も戻る | なし | 0 | `false` |
| `log` の `software_primaryPurpose` を `application` にした | `primaryPackagePurpose` は `APPLICATION` になり、`vendorNote` も戻る | `/primaryPackagePurpose` | 0 | `false` |
| `log-2.0.tgz` の `name` を `x.tgz` にした | `log` の `packageFileName` がなくなり、`vendorNote` は戻る | なし | 2 | `false` |
| `log` の `supportLevel` を `support` にした | SPDX 2.3 に場所がないため、変わらない | なし | 1 | `true` |
| パッケージ `log` を削除した | `log` はない | `/primaryPackagePurpose`、`/vendorNote` | 5 | `false` |

3行目の結果は、[変換規則](conversion-rules.md)による。逆変換は、名前から作った識別子によって `packageFileName` のファイルを見分ける。そのため、ファイル名を変更するときは `RESTORED` を編集する。`lostEdits` には、新しいファイルと、`log` からそのファイルへの関係がある。

最後の行の `lostEdits` には、`log` のファイルとライセンス、`log` の関係がある。これらは出力に残っているが、パッケージがなければ SPDX 2.3 に書けない。

### 2つのステップの変換

SPDX 2.3 と CycloneDX の間の変換は SPDX 3.0.1 を経由するため、損失リストが2つになる。最後のステップから先に復元する。

```sh
bomsmith convert json spec-sources/spdx-context.jsonld in.spdx.json mid.json report1.json --loss-list losses1.json
bomsmith convert spdx3-to-cdx spec-sources/spdx-context.jsonld mid.json out.cdx.json report2.json --loss-list losses2.json
bomsmith restore spec-sources/spdx-context.jsonld out.cdx.json losses2.json mid-restored.json report3.json
bomsmith restore spec-sources/spdx-context.jsonld mid-restored.json losses1.json restored.json report4.json
```

最後のコマンドは、`mid-restored.json` が `losses1.json` の示すファイルではないという警告を出すことがある。ファイルのバイト列が `mid.json` と異なるためである。出力の行に `givesInputBack=true` があれば、結果の内容は入力と同じである。
