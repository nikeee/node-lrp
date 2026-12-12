// @ts-check
import { evalLRP } from "./lrp.js";

const blockSize = 16;

/**
 * @param {Buffer} a
 * @param {Buffer} b
 * @returns {Buffer<ArrayBuffer>}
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
 * Left shift operation on a buffer by one bit
 * @param {Buffer} buf
 * @returns {Buffer}
 */
function leftShift(buf) {
	const result = Buffer.allocUnsafe(buf.length);
	let carry = 0;

	for (let i = buf.length - 1; i >= 0; i--) {
		const newCarry = (buf[i] & 0x80) >> 7;
		result[i] = ((buf[i] << 1) | carry) & 0xff;
		carry = newCarry;
	}

	return result;
}

/**
 * Generate CMAC subkeys K1 and K2
 * @param {Buffer} kPrime
 * @param {ReadonlyArray<Buffer>} plaintexts
 * @returns {{K1: Buffer, K2: Buffer}}
 *
 * @see Section 2.4
 */
export function deriveKeys(kPrime, plaintexts) {
	// Rb constant for GF(2^128)
	const Rb = Buffer.alloc(blockSize);
	Rb[blockSize - 1] = 0x87;

	// L = LRP(kPrime, plaintexts, 0^128, final=true)
	const x = new Array(blockSize * 2).fill(0); // Convert 0^128 to nibbles (all zeros)
	const L = evalLRP(kPrime, plaintexts, x, true);

	// K1 = L << 1 if MSB(L) = 0, else (L << 1) XOR Rb
	const msb = (L[0] & 0x80) !== 0;
	let K1 = leftShift(L);
	if (msb) {
		K1 = xor(K1, Rb);
	}

	// K2 = K1 << 1 if MSB(K1) = 0, else (K1 << 1) XOR Rb
	const msb2 = (K1[0] & 0x80) !== 0;
	let K2 = leftShift(K1);
	if (msb2) {
		K2 = xor(K2, Rb);
	}

	return { K1, K2 };
}

/**
 * @param {Buffer} kPrime
 * @param {ReadonlyArray<Buffer>} plaintexts
 * @param {Buffer} data
 * @returns {Buffer}
 *
 * @see Section 2.4.1, Algorithm 6
 */
export function lrpCmac(kPrime, plaintexts, data) {
	if (!Buffer.isBuffer(data)) {
		throw new TypeError("`data` must be a Buffer.");
	}

	const { K1, K2 } = deriveKeys(kPrime, plaintexts);

	const n = data.byteLength === 0 ? 1 : Math.ceil(data.byteLength / blockSize);
	const lastBlockComplete =
		data.byteLength > 0 && data.byteLength % blockSize === 0;

	let lastBlock = Buffer.alloc(blockSize);

	if (lastBlockComplete) {
		// Last block is complete: M_n XOR K1
		const startIdx = (n - 1) * blockSize;
		data.copy(lastBlock, 0, startIdx, startIdx + blockSize);
		lastBlock = xor(lastBlock, K1);
	} else {
		// Last block is incomplete: pad(M_n) XOR K2
		// Padding Method 2: append 0x80 followed by 0x00 bytes
		const startIdx = (n - 1) * blockSize;
		const remaining = data.byteLength - startIdx;

		if (remaining > 0) {
			data.copy(lastBlock, 0, startIdx, data.byteLength);
		}
		lastBlock[remaining] = 0x80;
		// Rest is already 0x00 from Buffer.alloc

		lastBlock = xor(lastBlock, K2);
	}

	// Process all blocks except the last
	let y = Buffer.alloc(blockSize);

	for (let i = 0; i < n - 1; i++) {
		const block = data.subarray(i * blockSize, (i + 1) * blockSize);
		y = xor(y, block);

		// Convert y buffer to nibbles for evalLRP
		const nibbles = [];
		for (let j = 0; j < y.length; j++) {
			nibbles.push((y[j] >> 4) & 0x0f);
			nibbles.push(y[j] & 0x0f);
		}

		y = evalLRP(kPrime, plaintexts, nibbles, true);
	}

	// Process last block
	y = xor(y, lastBlock);

	// Convert y buffer to nibbles for evalLRP
	const nibbles = [];
	for (let j = 0; j < y.length; j++) {
		nibbles.push((y[j] >> 4) & 0x0f);
		nibbles.push(y[j] & 0x0f);
	}

	return evalLRP(kPrime, plaintexts, nibbles, true);
}
