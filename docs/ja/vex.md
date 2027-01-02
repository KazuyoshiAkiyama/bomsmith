# vex コマンドが判定を選択して確認する方法

[English](../vex.md)

`bomsmith vex merge` は、同じ脆弱性と製品についての判定が複数あるときに、その中から1つを選択する。また、`bomsmith vex drift` は、最新の SBOM に合わなくなった判定を見つける。この文書は、選択と確認の規則を規定する。`vex` のすべてのコマンドとそのオプション、ファイルは、[VEX 文書の管理](usage.md#vex-文書の管理)にある。

## 判定の定義

判定は、1つの製品の1つの脆弱性について、1人の作者が示す状態とその理由である。例えば、根拠を付けた `not_affected` がこれにあたる。判定は、製品の一部分を指すこともある。

- **同じ脆弱性。** CVE 識別子で判断し、CVE がない場合は別の識別子で判断する。別名も対象にする。
- **同じ作者。** 名前とメールアドレスで判断する。`Acme` と `Acme <security@example.com>` は別の作者である。作者が書かれていない判定は、1人の作者の判定として扱う。
- **同じ製品。** [`merge` のコンポーネントの規則](merging.md#同じコンポーネントの判定)で判断する。
- **同じ部分。** 製品の一部分についての判定と、製品全体についての判定は、別の判定である。一方が他方を置き換えることはない。

## vex merge の選択

`vex merge` は、まず作者ごとに最も新しい判定を選択する。残った判定の状態が異なる場合は、ポリシーで優先する作者を決める。ただし、同じ作者の同じ時刻の判定が異なる場合は、ポリシーでは決まらない。

### 2人の作者の判定

この例では、`Acme` が2月1日に判定を変更し、`Upstream` は別の状態を示している。破線の四角は、採用しない判定である。

**入力**

![入力](../assets/figures/vex-merge-inputs.svg)

3つの入力のそれぞれに、`shop` 1.0 の `CVE-2026-0001` についての判定が1つある。

**作者ごとの最新**

![作者ごとの最新](../assets/figures/vex-merge-newest.svg)

`Acme` の古い判定は採用しない。残る2つの判定は状態が異なるため、ポリシーがない場合、`vex merge` は判定のリストを出力し、終了コード1で終わる。

**ポリシーを使用する場合**

![ポリシーを使用する場合](../assets/figures/vex-merge-policy.svg)

ポリシーは `Acme` を優先するため、出力は `not_affected` になる。

```toml
authors = ["Acme", "Upstream"]
```

### 規則の結果

次の表の判定は、どれも `shop` 1.0 の `CVE-2026-0001` についてのものである。ポリシーは、上に示したものを使用する。

| 判定 | ポリシー | 出力の状態 |
| --- | --- | --- |
| `Acme`: 1月1日に `affected`、2月1日に `not_affected` | なし | `not_affected` |
| `Acme`: 1月1日に `affected` と `not_affected` の両方 | なし | なし、終了コード1 |
| `Acme`: `not_affected`。`Upstream`: `not_affected` | なし | `not_affected`。新しい方の判定を使用する |
| `Acme`: `not_affected`。`Upstream`: `affected` | なし | なし、終了コード1 |
| `Acme`: `not_affected`。`Upstream`: `affected` | あり | `not_affected` |
| `Acme`: `not_affected`。`Upstream`: `affected` | 次の例外を追加 | `affected` |
| `Acme`: `not_affected`。`Upstream`: 部分 `log` について `affected` | なし | `affected` と `not_affected` |

例外は、1つの脆弱性または製品について、優先する作者を指定する。これは `authors` より優先される。

```toml
[[exception]]
vulnerability = "CVE-2026-0001"
product = "pkg:npm/shop@1.0"
author = "Upstream"
reason = "The upstream project tested this version"
```

## vex drift の確認

バージョンを示す判定は、製品のそのバージョンと、その時点の構成についてのものである。一方、バージョンのない Package URL についての判定は、すべてのバージョンを対象にする。`vex drift` は、この判定を最新の SBOM と比較する。`--approved` を付けると、チームが判定を承認したときの SBOM と最新の SBOM も比較する。

### 判定の前提

この例では、`Acme` が、`CVE-2026-0001` は `shop` 1.0 に影響しないと判定している。`shop` は `log` を必要とし、開発では `linter` を使用する。赤い四角は、変更によって判定が違反になった箇所である。

**承認時の SBOM**

![承認時の SBOM](../assets/figures/vex-drift-approved.svg)

判定の前提は、`shop` 1.0 と `log` 2.0 である。`linter` は開発だけで必要なため、前提に含まれない。

**`version-changed`**

![version-changed](../assets/figures/vex-drift-version.svg)

SBOM には `shop` 1.1 しかなく、このバージョンについての判定はない。

**`basis-changed`**

![basis-changed](../assets/figures/vex-drift-basis.svg)

`shop` は同じであるが、`log` は 2.1 になっている。この変更によって、脆弱性に関わるコードが使用される可能性があるため、判定を再確認する必要がある。一方、`linter` の新しいバージョンは報告しない。

### 状態ごとの結果

次の表では、承認時の SBOM として図の SBOM を使用する。最後の3行では、スキャナーも `CVE-2026-0001` を検出している。

| `shop` 1.0 についての判定 | 最新の SBOM | 結果 |
| --- | --- | --- |
| `not_affected` | 変更なし | なし |
| `not_affected` | `log` 2.1 | `basis-changed` |
| `not_affected` | `linter` 3.1 | なし |
| `affected` | `log` 2.1 | なし |
| `not_affected` | `shop` 1.1 | `version-changed` |
| `not_affected` | `shop` がない | `product-gone` |
| `fixed` | スキャナーが `shop` を示す | `fixed-but-detected` |
| `fixed` | スキャナーが `log` を示す | `fixed-but-detected` |
| `affected` | スキャナーが `shop` を示す | なし |

`product-gone` は警告であり、ほかの結果は違反である。違反が見つかると、`vex drift` は終了コード1で終わる。

### 報告がない場合の意味

`vex drift` が確認できるのは、入力に書かれている内容だけである。`--approved` がない場合は `basis-changed` を、`--detected` がない場合は `fixed-but-detected` と `undecided` を検出しない。実行しなかった確認は、`not-checked` の行に示す。また、製品が必要とするものは SBOM に書かれている必要がある。SBOM に `log` がない場合や、`shop` から `log` への関係がない場合は、`log` の変更を検出せず、そのことを示す行も出力しない。
