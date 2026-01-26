// Algorithm 1: Generate secret plaintexts
export { generatePlaintexts } from "./lrp.js";

// Algorithm 2: Generate updated keys
export { generateUpdatedKeys } from "./lrp.js";

// Algorithm 3: LRP evaluation
export {
	evalLRP,
	deriveNibbleArray,
	parseNibbleNumber,
} from "./lrp.js";

// Algorithm 4: LRICB encryption
export { encrypt } from "./lrp.js";

// Algorithm 5: LRICB decryption
export { decrypt } from "./lrp.js";

// Algorithm 6: LRP-CMAC
export { lrpCmac, deriveKeys } from "./cmac.js";
