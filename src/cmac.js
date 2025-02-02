/**
 * @param {Buffer} kPrime
 * @param {ReadonlyArray<Buffer>} plaintexts
 * @param {Buffer} data
 * @returns {ReadonlyArray<Buffer>}
 *
 * @see Section 2.4.1, Algorithm 6
 */
export function lrpCmac(plaintexts, data) {
	const y = Buffer.alloc(16);

	const i = 0;

	throw new Error("Not implemented");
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
	for (let i = 0; i < res.length; ++i) {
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
