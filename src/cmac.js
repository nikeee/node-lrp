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
 * @param {Buffer} kPrime
 * @param {ReadonlyArray<Buffer>} plaintexts
 * @returns {ReadonlyArray<Buffer>}
 *
 * @see Section 2.4
 */
export function deriveKeys() {
	throw new Error("Not implemented");
}
