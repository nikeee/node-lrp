import { evalLRP } from "./lrp.js";

const blockSize = 16;

/**
 * @param {Buffer} kPrime
 * @param {ReadonlyArray<Buffer>} plaintexts
 * @param {Buffer} data
 * @returns {ReadonlyArray<Buffer>}
 *
 * @see Section 2.4.1, Algorithm 6
 */
export function lrpCmac(kPrime, plaintexts, data) {
	let y = Buffer.alloc(16);

	const wholeBlockCount = (data.byteLength / blockSize) | 0;

	// TODO: Check bounds
	for (let blockIndex = 0; blockIndex < wholeBlockCount; ++blockIndex) {
		const block = data.subarray(
			blockIndex * blockSize,
			(blockIndex + 1) * blockSize,
		);

		y = xor(y, block);
		y = evalLRP(kPrime, plaintexts, y, true);
	}

	// TODO: xor over last bock
	// TODO: Fill rest with 0x00
	// ???
	// TODO: Add padding

	return evalLRP(kPrime, plaintexts, y, true);
}

/**
 * @param {Buffer} a
 * @param {Buffer} b
 * @returns {Buffer}
 */
function xor(a, b) {
	if (a.byteLength !== b.byteLength) {
		throw new Error("a and b have to be the same length");
	}

	const res = Buffer.allocUnsafe(a.byteLength);
	for (let i = 0; i < res.byteLength; ++i) {
		res[i] = (a[i] ^ b[i]) & 0xff;
	}
	return res;
}

/**
 * @param {Buffer} kPrime
 * @param {ReadonlyArray<Buffer>} plaintexts
 * @returns {ReadonlyArray<Buffer>}
 *
 * @see Section 2.4
 */
export function deriveKeys() {
	throw new Error("Not implemented");
}
