# node-lrp

```sh
npm install
```

```js
import { decrypt, encrypt, generatePlaintexts, generateUpdatedKeys, lrpCmac } from "@nikeee/lrp";

const key = Buffer.from("E0C4935FF0C254CD2CEF8FDDC32460CF", "hex");
const plaintexts = generatePlaintexts(key);
const [kPrime] = generateUpdatedKeys(1, key);

const ct = encrypt(kPrime, Buffer.from("hello"), plaintexts, { value: 0n, widthInNibbles: 8 }, true);
const pt = decrypt(kPrime, ct, plaintexts, { value: 0n, widthInNibbles: 8 }, true);
const mac = lrpCmac(kPrime, plaintexts, ct);
```

## Documents
- [AN12304](https://www.nxp.com/docs/en/application-note/AN12304.pdf)
