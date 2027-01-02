# bomsmith の日本語文書

<img src="../assets/logo-512.png" alt="bomsmith のロゴ。鍛冶屋が金床の上で依存グラフを打ち、火花が散っている" width="240">

bomsmith は、SPDX 2.3、SPDX 3.0.1、CycloneDX の間で SBOM を変換するプログラムである。どの変換でも、出力から元に戻せない値を損失リストに書き出せる。`bomsmith restore` は、損失リストを使って入力を復元する。

どの形式の SBOM も、検証と、規則パックによるチェックができる。さらに、2つの SBOM の比較、複数の SBOM のマージ、一部の取り出し、ライセンス掲示の作成、署名のコマンドもある。

## 利用方法

- [使い方](usage.html)は、各コマンドとそのファイル、終了コードを説明する。
  - [convert と restore が値を保つ方法](converting.html)は、入力の値を書く場所と、編集した出力に対する `bomsmith restore` の動作の仕様である。
  - [diff と drift が SBOM を比較する方法](comparing.html)は、`bomsmith diff` と `bomsmith drift` の比較の対象と、ポリシーによる判定の仕様である。
  - [merge が SBOM をまとめる方法](merging.html)は、`bomsmith merge` がまとめるコンポーネント、値、関係の仕様である。
  - [slice がコンポーネントを選択する方法](slicing.html)は、`bomsmith slice` が探索する関係と、停止する条件の仕様である。
  - [vex コマンドが判定を選択して確認する方法](vex.html)は、`bomsmith vex merge` が選択する判定と、`bomsmith vex drift` が報告する判定の仕様である。
  - [規則パックの書き方](custom-packs.html)は、組織の規則を `bomsmith check` に追加する方法を示す。

## 実例

- [変換の実例](../conversion-examples/ja/index.html)は、bomsmith が値をどのように変換するかを、実際のファイルで種類ごとに示す。
- [コマンドの実例](../command-examples/ja/index.html)は、SBOM の比較、マージ、一部の取り出し、署名の方法を、実際のファイルで示す。

### SPDX 2.3 から SPDX 3.0.1 への文書全体の変換

各ページ（英語）は、SPDX 2.3 の要素が出力のどこに入ったかを示す。ファイルは、リポジトリの [`examples/`](https://github.com/KazuyoshiAkiyama/bomsmith/tree/main/examples) にある。

{links}

`lossy` は意図的に誤った形式にしてあるので、その出力は妥当な SPDX 3.0.1 ではない。

## 規則

[変換規則](conversion-rules.html)は、SPDX 2.3 と SPDX 3.0.1 の間の変換のリファレンスである。[損失リストと復元](loss-list.html)は、損失リストを読み書きするプログラムのための仕様である。

## プロジェクト

[ロードマップ](roadmap.html)は、変換と検証を土台とする機能とその状態を示す。[bomsmith の SBOM](sbom.html)は、bomsmith 自身の SBOM で、ファイルとビューアーから利用できる。
