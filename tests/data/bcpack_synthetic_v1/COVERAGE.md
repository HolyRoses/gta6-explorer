# Fixture coverage and hashes

Dictionary indices below are zero-based non-neutral entries. Exact block/distance and
legacy storage-slot records are in `manifest.json`. SHA-256 values identify full files,
not individual blocks. All expected output files come from the executed SDK oracle.

## BC1

| Fixture | Blocks | Input bytes | Output bytes | Endpoint entries | Index entries |
| --- | ---: | ---: | ---: | --- | --- |
| `bc1-neutral` | 2 | 84 | 16 | none | none |
| `bc1-endpoint-presets` | 8 | 146 | 64 | 0, 1, 16, 63, 126, 127, 191, 247 | none |
| `bc1-index-presets` | 8 | 146 | 64 | none | 0, 1, 16, 63, 126, 127, 191, 247 |
| `bc1-split-presets` | 8 | 146 | 64 | 0, 1, 16, 63, 126, 127, 191, 247 | 0, 1, 16, 63, 126, 127, 191, 247 |
| `bc1-quadrant-ranks` | 256 | 2824 | 2048 | none | none |
| `bc1-history-transitions` | 48 | 546 | 384 | none | none |
| `bc1-ring-fragments` | 520 | 6290 | 4160 | none | none |
| `bc1-seeded-rans` | 64 | 963 | 512 | 0, 2, 6, 12, 13, 14, 16, 23, 26, 32, 33, 35, 43, 52, 68, 72, 84, 86, 123, 130, 152, 177, 181, 192, 203, 207, 214, 218, 220, 222, 239, 242 | 0, 2, 5, 12, 18, 24, 33, 43, 52, 68, 123, 234, 239 |

### bc1-neutral

- Input: [`bc1-neutral.bcpack`](fixtures/bc1-neutral.bcpack)
- Input SHA-256: `6ecfff4b4978ad4c775dc2d7bd8811a122ffd160b469adc0a620e2cf6c3f3739`
- Output: [`bc1-neutral.bcn`](fixtures/bc1-neutral.bcn)
- Output SHA-256: `669b1571eb63215a250410677ef9b787cc14425fa7c22c5cda6792cbde931d6d`

### bc1-endpoint-presets

- Input: [`bc1-endpoint-presets.bcpack`](fixtures/bc1-endpoint-presets.bcpack)
- Input SHA-256: `3df7515540036b99479b4b4897373aeb8d9e5cb6f5d47123eb20618d50410902`
- Output: [`bc1-endpoint-presets.bcn`](fixtures/bc1-endpoint-presets.bcn)
- Output SHA-256: `5707d34f039c38b6f3629768fed1a36f12b75cddc8ac53a29fe0830f80bb12c5`

### bc1-index-presets

- Input: [`bc1-index-presets.bcpack`](fixtures/bc1-index-presets.bcpack)
- Input SHA-256: `f09e15e6850e8f7fc1f3e15f477d79b072c3a302fab74ed5ea2b5336e9fab166`
- Output: [`bc1-index-presets.bcn`](fixtures/bc1-index-presets.bcn)
- Output SHA-256: `a4b518e0277acebeaddc5f597c53a62f464508283fad2a3c7bd7ef28e83f5fe6`

### bc1-split-presets

- Input: [`bc1-split-presets.bcpack`](fixtures/bc1-split-presets.bcpack)
- Input SHA-256: `e092ae600189da63b099435b1d41e45cdef9bd8804f4706040918c3ce65b1ce7`
- Output: [`bc1-split-presets.bcn`](fixtures/bc1-split-presets.bcn)
- Output SHA-256: `a8e54ab81b3f7814937d23056f306e7b0280c582dbeb7f7b1095e55063fbe83e`

### bc1-quadrant-ranks

- Input: [`bc1-quadrant-ranks.bcpack`](fixtures/bc1-quadrant-ranks.bcpack)
- Input SHA-256: `d443d42800a2414459d6c5b733771c8a3884fd1ef307eb5e96e20c813f595007`
- Output: [`bc1-quadrant-ranks.bcn`](fixtures/bc1-quadrant-ranks.bcn)
- Output SHA-256: `27ee9acc42a6281c709d5562898a92d3971d11bae5ae746986ac6a805c39a542`

### bc1-history-transitions

- Input: [`bc1-history-transitions.bcpack`](fixtures/bc1-history-transitions.bcpack)
- Input SHA-256: `eddcb685261cba112e7c0e0c830bb9d376046fbd7bb043a99604b8485b8d4a53`
- Output: [`bc1-history-transitions.bcn`](fixtures/bc1-history-transitions.bcn)
- Output SHA-256: `9108eb6fe457c05ecbf574bf7d85ea6d190fc48f2b3568379d0d02b30196a491`

### bc1-ring-fragments

- Input: [`bc1-ring-fragments.bcpack`](fixtures/bc1-ring-fragments.bcpack)
- Input SHA-256: `f2fb483228ad227b3f3782b0d06b9b4f6e538436406069b0d578246a1a7376e4`
- Output: [`bc1-ring-fragments.bcn`](fixtures/bc1-ring-fragments.bcn)
- Output SHA-256: `12990e69421c98788aed37652e5fbed4f829d829670110cc3b9033c6e9ed4381`

### bc1-seeded-rans

- Input: [`bc1-seeded-rans.bcpack`](fixtures/bc1-seeded-rans.bcpack)
- Input SHA-256: `b5ef962930422a453d8c4faed219a3e34985f94c81463aac10947c5ead0c79bb`
- Output: [`bc1-seeded-rans.bcn`](fixtures/bc1-seeded-rans.bcn)
- Output SHA-256: `3a80a93701035cc086fc74aab73dbd4d06eb713e1645c8828782d179b552c6fe`

## BC3

| Fixture | Blocks | Input bytes | Output bytes | Endpoint entries | Index entries |
| --- | ---: | ---: | ---: | --- | --- |
| `bc3-neutral` | 2 | 104 | 32 | none | none |
| `bc3-endpoint-presets` | 8 | 213 | 128 | 0, 1, 16, 63, 126, 127, 191, 247 | none |
| `bc3-index-presets` | 8 | 213 | 128 | none | 0, 1, 16, 63, 126, 127, 191, 247 |
| `bc3-split-presets` | 8 | 213 | 128 | 0, 1, 16, 63, 126, 127, 191, 247 | 0, 1, 16, 63, 126, 127, 191, 247 |
| `bc3-audit-endpoint-slots` | 8 | 213 | 128 | 9, 89, 129, 184, 220, 225, 226, 253 | none |
| `bc3-history-transitions` | 48 | 1002 | 768 | none | none |
| `bc3-ring-fragments` | 520 | 11601 | 8320 | none | none |
| `bc3-seeded-rans` | 64 | 1976 | 1024 | 4, 8, 16, 17, 18, 19, 21, 27, 34, 39, 40, 45, 51, 67, 104, 111, 114, 153, 155, 158, 176, 180, 195, 196, 213, 214 | 8, 9, 10, 13, 16, 18, 31, 33, 34, 40, 52, 78, 104, 114, 155, 176, 177, 180, 195, 214 |

### bc3-neutral

- Input: [`bc3-neutral.bcpack`](fixtures/bc3-neutral.bcpack)
- Input SHA-256: `f917ec77012e06ccec617d648a80a9782c8874ec7f04c2edd642cb15a4ee94d5`
- Output: [`bc3-neutral.bcn`](fixtures/bc3-neutral.bcn)
- Output SHA-256: `b58b41f292f765087b2cec9e382ae6b392ffbf3ad3a3b6685a902f30ad3187cc`

### bc3-endpoint-presets

- Input: [`bc3-endpoint-presets.bcpack`](fixtures/bc3-endpoint-presets.bcpack)
- Input SHA-256: `b312a67e0a9e0d39ffb2cbc146fa869f02a4e11bbcb0acc7d00539fcbf1b78b0`
- Output: [`bc3-endpoint-presets.bcn`](fixtures/bc3-endpoint-presets.bcn)
- Output SHA-256: `cfe61d9a9c466f7106beb40b48dd8ba327c4a11aa6f8349d849a0b48210b6f98`

### bc3-index-presets

- Input: [`bc3-index-presets.bcpack`](fixtures/bc3-index-presets.bcpack)
- Input SHA-256: `8d7158dba19e84ce3c812370b8ba507b3b1acc9f342225847af1bda620f9b169`
- Output: [`bc3-index-presets.bcn`](fixtures/bc3-index-presets.bcn)
- Output SHA-256: `fb97cc16ddba17b7bd72c4b98c5c3a94825de411f378243d048c4a8dff741f8e`

### bc3-split-presets

- Input: [`bc3-split-presets.bcpack`](fixtures/bc3-split-presets.bcpack)
- Input SHA-256: `63c2b10e6091ab1e2aeff5ebad08ca3cb971f9eb1b828be9288e4f8d6482787f`
- Output: [`bc3-split-presets.bcn`](fixtures/bc3-split-presets.bcn)
- Output SHA-256: `5fd165c279535f098d03b01885cc66427ca8f5eeba13fc5d9f6d5c60f8ce886b`

### bc3-audit-endpoint-slots

- Input: [`bc3-audit-endpoint-slots.bcpack`](fixtures/bc3-audit-endpoint-slots.bcpack)
- Input SHA-256: `4fc59dead9335b9e4d636a90852286d1a8261897bcc26cd00e8c18acd946d5db`
- Output: [`bc3-audit-endpoint-slots.bcn`](fixtures/bc3-audit-endpoint-slots.bcn)
- Output SHA-256: `c184ad168be1bce9da62a9d004ec8fa4b997f277e3ac73f985bafe921acc4674`

### bc3-history-transitions

- Input: [`bc3-history-transitions.bcpack`](fixtures/bc3-history-transitions.bcpack)
- Input SHA-256: `e144109351555f1fa3a98a608369f3d5a5112204973839056b2a3568b323b762`
- Output: [`bc3-history-transitions.bcn`](fixtures/bc3-history-transitions.bcn)
- Output SHA-256: `b6250ef2ba248a3e6db3f805f06e809cf7b27e27105d70307651c67d4ed8ab96`

### bc3-ring-fragments

- Input: [`bc3-ring-fragments.bcpack`](fixtures/bc3-ring-fragments.bcpack)
- Input SHA-256: `183660125479f3f387080b123e22233666dc5a4059edaf27652d551ee86dbad6`
- Output: [`bc3-ring-fragments.bcn`](fixtures/bc3-ring-fragments.bcn)
- Output SHA-256: `a495c53414f1b78dfad0c9a2f56b1ad6929312b819a43d71e88b81f6b9fb2839`

### bc3-seeded-rans

- Input: [`bc3-seeded-rans.bcpack`](fixtures/bc3-seeded-rans.bcpack)
- Input SHA-256: `b32d7a69c4440a4c6cbc72bfd4e1de004af6c79886db225f4e5cd8317b050fb4`
- Output: [`bc3-seeded-rans.bcn`](fixtures/bc3-seeded-rans.bcn)
- Output SHA-256: `4ae06b9452cc6f43a4d8f4f4692ad95eba15904e15006002133c103dcdec9279`

## BC4

| Fixture | Blocks | Input bytes | Output bytes | Endpoint entries | Index entries |
| --- | ---: | ---: | ---: | --- | --- |
| `bc4-neutral` | 2 | 84 | 16 | none | none |
| `bc4-endpoint-presets` | 8 | 148 | 64 | 0, 1, 16, 63, 126, 127, 191, 247 | none |
| `bc4-index-presets` | 8 | 148 | 64 | none | 0, 1, 16, 63, 126, 127, 191, 247 |
| `bc4-split-presets` | 8 | 148 | 64 | 0, 1, 16, 63, 126, 127, 191, 247 | 0, 1, 16, 63, 126, 127, 191, 247 |
| `bc4-audit-endpoint-slots` | 8 | 148 | 64 | 8, 32, 71, 101, 136, 162, 171, 230 | none |
| `bc4-history-transitions` | 48 | 548 | 384 | none | none |
| `bc4-ring-fragments` | 520 | 6324 | 4160 | none | none |
| `bc4-seeded-rans` | 64 | 1073 | 512 | 1, 3, 6, 7, 16, 18, 20, 22, 23, 26, 42, 52, 58, 72, 74, 79, 87, 95, 99, 113, 117, 129, 179, 182, 187, 188, 191, 195, 198, 200, 205, 208, 210, 225, 226, 229, 243, 244 | 1, 6, 9, 34, 72, 78, 118, 167 |

### bc4-neutral

- Input: [`bc4-neutral.bcpack`](fixtures/bc4-neutral.bcpack)
- Input SHA-256: `cdf5904697671d3ca154016e304a32b36a9eee0a43bf51bf6b2d1df53a82feda`
- Output: [`bc4-neutral.bcn`](fixtures/bc4-neutral.bcn)
- Output SHA-256: `e2e6fcf22f17a3b4ef28b3fa46a62b7fdca831759eb7d765d178c0edcace2cab`

### bc4-endpoint-presets

- Input: [`bc4-endpoint-presets.bcpack`](fixtures/bc4-endpoint-presets.bcpack)
- Input SHA-256: `efc52fe4cf9ea5802f1f85579734b590e9fa1680b4f1a84de4d9c589b3855377`
- Output: [`bc4-endpoint-presets.bcn`](fixtures/bc4-endpoint-presets.bcn)
- Output SHA-256: `31cf38eca92d0e820f29a58e710519d1e5f123368295e9585e9acb00de4ed63c`

### bc4-index-presets

- Input: [`bc4-index-presets.bcpack`](fixtures/bc4-index-presets.bcpack)
- Input SHA-256: `578f1c8d6256b6684f04ecc1a8e8614bea1a6661a0ae20944f1ae4d49394c314`
- Output: [`bc4-index-presets.bcn`](fixtures/bc4-index-presets.bcn)
- Output SHA-256: `2a7df809397f3b5c7f31826daa6ac63e3bf852d9b991685e1b3587b368e5ae3f`

### bc4-split-presets

- Input: [`bc4-split-presets.bcpack`](fixtures/bc4-split-presets.bcpack)
- Input SHA-256: `0569bd0eef78e342c4d10f97b2d603f788536d3588a6d25e095faf9ca0272a46`
- Output: [`bc4-split-presets.bcn`](fixtures/bc4-split-presets.bcn)
- Output SHA-256: `9f06af54d1e2cbeb4c66bf5953736dbdf20bf4c1fc18609094209d50c7ade383`

### bc4-audit-endpoint-slots

- Input: [`bc4-audit-endpoint-slots.bcpack`](fixtures/bc4-audit-endpoint-slots.bcpack)
- Input SHA-256: `bd5dfdcdc965d835b58e233f964d1fb4d439458f76550d2c81db92287447221f`
- Output: [`bc4-audit-endpoint-slots.bcn`](fixtures/bc4-audit-endpoint-slots.bcn)
- Output SHA-256: `a00d61aa109766c615170f2899997b65b871d4a5dee88122d672607f120756b3`

### bc4-history-transitions

- Input: [`bc4-history-transitions.bcpack`](fixtures/bc4-history-transitions.bcpack)
- Input SHA-256: `7f95388f3683f5a5357a6ee1364379370e2b54978acd71d9ffada7f753285bc4`
- Output: [`bc4-history-transitions.bcn`](fixtures/bc4-history-transitions.bcn)
- Output SHA-256: `52fc148296a68c0be3b9f4868742935e941dd8539c3ef826a52eadaa95b5ca4b`

### bc4-ring-fragments

- Input: [`bc4-ring-fragments.bcpack`](fixtures/bc4-ring-fragments.bcpack)
- Input SHA-256: `cb570d421ea00750a3d50f8f73174e9879f789e9a318e828eb350facb6ad0ad5`
- Output: [`bc4-ring-fragments.bcn`](fixtures/bc4-ring-fragments.bcn)
- Output SHA-256: `b3c428356a34848cbb12ce5665ee94af505b6ed5d91691a4303038e68e392243`

### bc4-seeded-rans

- Input: [`bc4-seeded-rans.bcpack`](fixtures/bc4-seeded-rans.bcpack)
- Input SHA-256: `d8fe5a6da9dabf891772b11ea411845e4b4cd4a065d4403b365531f517ef9fa0`
- Output: [`bc4-seeded-rans.bcn`](fixtures/bc4-seeded-rans.bcn)
- Output SHA-256: `0dd3a82ce1d525818c5cd4e98bb1be5004adeec5253cdd90591551ba8543d9c4`

## BC5

| Fixture | Blocks | Input bytes | Output bytes | Endpoint entries | Index entries |
| --- | ---: | ---: | ---: | --- | --- |
| `bc5-neutral` | 2 | 106 | 32 | none | none |
| `bc5-endpoint-presets` | 8 | 214 | 128 | 0, 1, 16, 63, 126, 127, 191, 247 | none |
| `bc5-index-presets` | 8 | 214 | 128 | none | 0, 1, 16, 63, 126, 127, 191, 247 |
| `bc5-split-presets` | 8 | 214 | 128 | 0, 1, 16, 63, 126, 127, 191, 247 | 0, 1, 16, 63, 126, 127, 191, 247 |
| `bc5-audit-endpoint-slots` | 8 | 214 | 128 | 4, 44, 89, 143, 185, 231, 239, 252 | none |
| `bc5-history-transitions` | 48 | 1004 | 768 | none | none |
| `bc5-ring-fragments` | 520 | 11634 | 8320 | none | none |
| `bc5-seeded-rans` | 64 | 1989 | 1024 | 3, 4, 5, 12, 13, 16, 24, 32, 34, 44, 47, 59, 60, 63, 101, 104, 114, 115, 127, 140, 159, 178, 183, 191, 192, 197, 206, 215, 217, 222, 223, 235 | 2, 3, 13, 38, 55, 104, 113, 114, 124, 127, 178, 185 |

### bc5-neutral

- Input: [`bc5-neutral.bcpack`](fixtures/bc5-neutral.bcpack)
- Input SHA-256: `aeeed5907f4256d431779f16f63bb706be0a4c3d63fc1b4a93f7d089d0696fc0`
- Output: [`bc5-neutral.bcn`](fixtures/bc5-neutral.bcn)
- Output SHA-256: `5f5656089da13cefb51f56151fbdebff310c7b3d15b38390af9c82f9a30d8c81`

### bc5-endpoint-presets

- Input: [`bc5-endpoint-presets.bcpack`](fixtures/bc5-endpoint-presets.bcpack)
- Input SHA-256: `47171a27254983ab78183e294c96fd6e1014486048b92fa9f263d5e2d9c89705`
- Output: [`bc5-endpoint-presets.bcn`](fixtures/bc5-endpoint-presets.bcn)
- Output SHA-256: `9bac5ece5335e232333d83548a1fee334af2a9f51206ca80fdb061351015c0e7`

### bc5-index-presets

- Input: [`bc5-index-presets.bcpack`](fixtures/bc5-index-presets.bcpack)
- Input SHA-256: `321c72874ba1b79fa19d8b1cb290a14bbbb02029e0464cdbd927951bb57e1b53`
- Output: [`bc5-index-presets.bcn`](fixtures/bc5-index-presets.bcn)
- Output SHA-256: `53f85cf07d663a141d8baa0c3f88a18e4476a16a4506178dd8f16e70a2b14b45`

### bc5-split-presets

- Input: [`bc5-split-presets.bcpack`](fixtures/bc5-split-presets.bcpack)
- Input SHA-256: `20cfdf6bbb93f7de62f0363b304b32d80822e0904982385e573dc6f48176f7d3`
- Output: [`bc5-split-presets.bcn`](fixtures/bc5-split-presets.bcn)
- Output SHA-256: `b5ca3896ff027de2a261d3f3c4b96c2f6c8e6341367be5327a0e65ffbd2e50f4`

### bc5-audit-endpoint-slots

- Input: [`bc5-audit-endpoint-slots.bcpack`](fixtures/bc5-audit-endpoint-slots.bcpack)
- Input SHA-256: `1daf76ba3943f32ecc81deb66ba52b1cc1809f058caa3a2ee1aa653e4fa4df5c`
- Output: [`bc5-audit-endpoint-slots.bcn`](fixtures/bc5-audit-endpoint-slots.bcn)
- Output SHA-256: `1f31fce253bf8d4bbaca1718fd5e5fa27e5496ffb0cd839d6a03bfc39aef46a1`

### bc5-history-transitions

- Input: [`bc5-history-transitions.bcpack`](fixtures/bc5-history-transitions.bcpack)
- Input SHA-256: `210e883f12b031bfe500259599a1041ec77ec2510cc8d67c59e5fdcbb786c22a`
- Output: [`bc5-history-transitions.bcn`](fixtures/bc5-history-transitions.bcn)
- Output SHA-256: `a997f33d34cd08bc784a7e5ba75911083ae1991c7e387e0df6236346764ad920`

### bc5-ring-fragments

- Input: [`bc5-ring-fragments.bcpack`](fixtures/bc5-ring-fragments.bcpack)
- Input SHA-256: `3420d0bdfa321d0a7e1c1f60083953df90d41eb0fdaaa6e3a84084e3d6777287`
- Output: [`bc5-ring-fragments.bcn`](fixtures/bc5-ring-fragments.bcn)
- Output SHA-256: `e32fb23db1a1ddd4e5cbf961ac35ee9e96c0c0ff138bc162c9ca60b2da84dd13`

### bc5-seeded-rans

- Input: [`bc5-seeded-rans.bcpack`](fixtures/bc5-seeded-rans.bcpack)
- Input SHA-256: `20ca24a0121fa2a8a444ea6293782448d5d7316586bd63d61db77023a2e558e2`
- Output: [`bc5-seeded-rans.bcn`](fixtures/bc5-seeded-rans.bcn)
- Output SHA-256: `b7e30174f3236f83e2cefc30608f3c1c1c135d9b38749215096f8cdbdf4af15b`

## BC6H

| Fixture | Blocks | Input bytes | Output bytes | Endpoint entries | Index entries |
| --- | ---: | ---: | ---: | --- | --- |
| `bc6h-neutral` | 2 | 138 | 32 | none | none |
| `bc6h-endpoint-presets` | 8 | 293 | 128 | 0, 1, 16, 63, 126, 127, 191, 247 | none |
| `bc6h-index-presets` | 8 | 293 | 128 | none | 0, 1, 16, 63, 126, 127, 191, 247 |
| `bc6h-split-presets` | 8 | 293 | 128 | 0, 1, 16, 63, 126, 127, 191, 247 | 0, 1, 16, 63, 126, 127, 191, 247 |
| `bc6h-history-transitions` | 48 | 1402 | 768 | none | none |
| `bc6h-ring-fragments` | 520 | 16173 | 8320 | none | none |
| `bc6h-control-sweep` | 324 | 9462 | 5184 | none | none |
| `bc6h-seeded-rans` | 64 | 2616 | 1024 | 2, 12, 15, 16, 25, 27, 43, 51, 59, 115, 124, 158, 168, 177, 197, 200, 202, 204, 218, 224, 227, 230, 234 | 2, 7, 15, 16, 38, 51, 106, 115, 124, 157, 166, 177 |

### bc6h-neutral

- Input: [`bc6h-neutral.bcpack`](fixtures/bc6h-neutral.bcpack)
- Input SHA-256: `8f9c4e897ffc32fbbb04fe3973ebafe675684a5d9503bf205813c8651ac8679d`
- Output: [`bc6h-neutral.bcn`](fixtures/bc6h-neutral.bcn)
- Output SHA-256: `e07a6029e0babccb57b64a476250384565d9b8f65b04399ab413bbb890819a9b`

### bc6h-endpoint-presets

- Input: [`bc6h-endpoint-presets.bcpack`](fixtures/bc6h-endpoint-presets.bcpack)
- Input SHA-256: `11111ad83e44da00703b6322dc7980167def2f40e42c52f4b88ec1a66dd091ce`
- Output: [`bc6h-endpoint-presets.bcn`](fixtures/bc6h-endpoint-presets.bcn)
- Output SHA-256: `88768626fc62b294bdfb803ad2f8c615a17b768097bd060f00c35aed7ca0e891`

### bc6h-index-presets

- Input: [`bc6h-index-presets.bcpack`](fixtures/bc6h-index-presets.bcpack)
- Input SHA-256: `580926fae813fd7da744c2ea653fd45484f15fc7c4e06810f39653c7c6672d5c`
- Output: [`bc6h-index-presets.bcn`](fixtures/bc6h-index-presets.bcn)
- Output SHA-256: `391260eb051b61fd4d0538fa07e2e57048c4e74d0f041ced47394e3cb31f4358`

### bc6h-split-presets

- Input: [`bc6h-split-presets.bcpack`](fixtures/bc6h-split-presets.bcpack)
- Input SHA-256: `daeca9ff404b26e194489103ae5e5af56801d7599ec73ebb9830ce308e1fb64d`
- Output: [`bc6h-split-presets.bcn`](fixtures/bc6h-split-presets.bcn)
- Output SHA-256: `b040efcbe56c469968a8347ba3f034db347c76a18edc168de80d4ba618b7ae43`

### bc6h-history-transitions

- Input: [`bc6h-history-transitions.bcpack`](fixtures/bc6h-history-transitions.bcpack)
- Input SHA-256: `e344904db620b9e84b762c085faf48418e6aba6ffe189fe5f6891e95dcd729ce`
- Output: [`bc6h-history-transitions.bcn`](fixtures/bc6h-history-transitions.bcn)
- Output SHA-256: `2c0dc1e8251649b37ba952af606506e597d0a9a03624020da211de71f9ee6aed`

### bc6h-ring-fragments

- Input: [`bc6h-ring-fragments.bcpack`](fixtures/bc6h-ring-fragments.bcpack)
- Input SHA-256: `035dd99e4c95042138d511ee475d83d1558b5aff974458f740f1b3e72ff7ea73`
- Output: [`bc6h-ring-fragments.bcn`](fixtures/bc6h-ring-fragments.bcn)
- Output SHA-256: `9822eba06a470cdf39245526697635fb0de6963f08c9a72f5982c36b535e634a`

### bc6h-control-sweep

- Input: [`bc6h-control-sweep.bcpack`](fixtures/bc6h-control-sweep.bcpack)
- Input SHA-256: `bfbe86d6c62ba9a52e69ef24233646914a0f2dd71e885883d89b2946513b6e2a`
- Output: [`bc6h-control-sweep.bcn`](fixtures/bc6h-control-sweep.bcn)
- Output SHA-256: `60cd220d83ef33e3f953e431aadffcd4abfc2d7b75f7ab087cd7aed49a9fa168`

### bc6h-seeded-rans

- Input: [`bc6h-seeded-rans.bcpack`](fixtures/bc6h-seeded-rans.bcpack)
- Input SHA-256: `dce9c88693c703fb8a564a5f07001ea406ba0766098d3091f44a7c3360e34612`
- Output: [`bc6h-seeded-rans.bcn`](fixtures/bc6h-seeded-rans.bcn)
- Output SHA-256: `de25063fa4738accba88624fd1d68787aa2b54ab5b1c2ae2d9960b2219065f17`

## BC7

| Fixture | Blocks | Input bytes | Output bytes | Endpoint entries | Index entries |
| --- | ---: | ---: | ---: | --- | --- |
| `bc7-neutral` | 2 | 140 | 32 | none | none |
| `bc7-endpoint-presets` | 8 | 307 | 128 | 0, 1, 16, 63, 126, 127, 191, 247 | none |
| `bc7-index-presets` | 8 | 307 | 128 | none | 0, 1, 16, 63, 126, 127, 191, 247 |
| `bc7-split-presets` | 8 | 307 | 128 | 0, 1, 16, 63, 126, 127, 191, 247 | 0, 1, 16, 63, 126, 127, 191, 247 |
| `bc7-history-transitions` | 48 | 1494 | 768 | none | none |
| `bc7-ring-fragments` | 520 | 17179 | 8320 | none | none |
| `bc7-control-sweep` | 285 | 8939 | 4560 | none | none |
| `bc7-seeded-rans` | 64 | 2806 | 1024 | 0, 1, 2, 21, 27, 34, 38, 44, 56, 58, 59, 70, 74, 76, 78, 99, 109, 113, 116, 120, 124, 135, 151, 155, 167, 180, 193, 199, 203, 207, 228, 229, 230, 235 | 0, 1, 2, 5, 6, 11, 16, 26, 27, 33, 39, 44, 55, 58, 76, 113, 114, 115, 123, 135, 151, 180, 193 |

### bc7-neutral

- Input: [`bc7-neutral.bcpack`](fixtures/bc7-neutral.bcpack)
- Input SHA-256: `2b3b665ba321521c4cdfef1ec355d4e5d5d104443276435676b6b9eac0b68f02`
- Output: [`bc7-neutral.bcn`](fixtures/bc7-neutral.bcn)
- Output SHA-256: `c11bdd8bc994ab4853d2f7438cb2237eca9b54f7d7b3d7c1c67534360433c5c8`

### bc7-endpoint-presets

- Input: [`bc7-endpoint-presets.bcpack`](fixtures/bc7-endpoint-presets.bcpack)
- Input SHA-256: `e01075529027a9c977758068989c98c24b101bcc7a41a7bfebb16a99abbb9b22`
- Output: [`bc7-endpoint-presets.bcn`](fixtures/bc7-endpoint-presets.bcn)
- Output SHA-256: `7339dbe5dd9c0a7ad527383b4bc648d9a3204327ed294ba6f976f575a2d6ba0b`

### bc7-index-presets

- Input: [`bc7-index-presets.bcpack`](fixtures/bc7-index-presets.bcpack)
- Input SHA-256: `7b3412e37435df0b987c3396c7fc428861307966a2c1b3cc61da55bd696d69ac`
- Output: [`bc7-index-presets.bcn`](fixtures/bc7-index-presets.bcn)
- Output SHA-256: `3fa7298110e49b88e0ee9323d7e38297d1da6cb00a181ab4b6bd3f2815f58842`

### bc7-split-presets

- Input: [`bc7-split-presets.bcpack`](fixtures/bc7-split-presets.bcpack)
- Input SHA-256: `1fbabce79934939c3cec63143977566f9019d23bd62886fbdf7a4dca82beb663`
- Output: [`bc7-split-presets.bcn`](fixtures/bc7-split-presets.bcn)
- Output SHA-256: `80af4d8f10519781aa854d8ddd0e2745c65698d360238d9e708d0f9946f97668`

### bc7-history-transitions

- Input: [`bc7-history-transitions.bcpack`](fixtures/bc7-history-transitions.bcpack)
- Input SHA-256: `005600cc9fa40e91f3a8427d24178579e243bfaaf543cafc6b4653cf4c209741`
- Output: [`bc7-history-transitions.bcn`](fixtures/bc7-history-transitions.bcn)
- Output SHA-256: `02939b09a8cc465a76978bb7ecc0b71eca2fecd98608de0a70c1f04f82dccb69`

### bc7-ring-fragments

- Input: [`bc7-ring-fragments.bcpack`](fixtures/bc7-ring-fragments.bcpack)
- Input SHA-256: `78ef8146022b5bd30086467352a54d80b32eed7b65ee918ef130b479a71c294c`
- Output: [`bc7-ring-fragments.bcn`](fixtures/bc7-ring-fragments.bcn)
- Output SHA-256: `e820bdb5d805218da27e3226c7fcfaa583fee4b873dc4420d62b298ba8e1e1ec`

### bc7-control-sweep

- Input: [`bc7-control-sweep.bcpack`](fixtures/bc7-control-sweep.bcpack)
- Input SHA-256: `9d824cad6eeb7a94eeb431e371a23613d5b6f406e6b2be22ffa75a3fd9858ef4`
- Output: [`bc7-control-sweep.bcn`](fixtures/bc7-control-sweep.bcn)
- Output SHA-256: `f3be2ed826501ee9d914539cea40cbe375fcbb30de06a15d2e133ea8fa0f1be7`

### bc7-seeded-rans

- Input: [`bc7-seeded-rans.bcpack`](fixtures/bc7-seeded-rans.bcpack)
- Input SHA-256: `0679b90fd2a704efa48828330c1129d829f690ad84eec921805500dd72b9e0df`
- Output: [`bc7-seeded-rans.bcn`](fixtures/bc7-seeded-rans.bcn)
- Output SHA-256: `e222227009c66fe52e14f03d2eed5420e2bc67972ba75b04737b1e357e2ce869`
