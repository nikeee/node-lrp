// @ts-check
import * as crypto from "node:crypto";

const blockSize = 16;

/**
 * @param {string} value
 * @param {"hex"} encoding Only hex is supported.
 * @returns {ReadonlyArray<number>}
 */
export function parseNibbleArray(value, encoding) {
	if (encoding !== "hex") {
		throw new Error('Only "hex" encoding is supported.');
	}

	if (value.length % 2 === 0) {
		const bytes = Buffer.from(value, "hex");
		const nibbles = new Array(bytes.byteLength * 2);
		for (let i = 0; i < bytes.byteLength; ++i) {
			const offset = i * 2;
			nibbles[offset] = (bytes[i] >> 4) & 0b1111;
			nibbles[offset + 1] = bytes[i] & 0b1111;
		}
		return nibbles;
	}

	let n = BigInt(`0x${value}`);
	const res = [];
	while (n > 0n) {
		const nibble = Number(n & 0b1111n);
		res.push(nibble);
		n >>= 4n;
	}

	return res.reverse();
}

/**
 * @param {Buffer} key
 * @param {Buffer} block
 * @param {Buffer} counter
 */
function encryptBlock(key, block, counter) {
	if (block.byteLength !== blockSize) {
		throw new Error(
			`\`block\` must be exaclty one block size (${blockSize} bytes) wide.`,
		);
	}
	throw new Error("Not implemented");
}

/**
 * @param {Buffer} key
 * @param {ReadonlyArray<Buffer>} plaintexts
 * @param {ReadonlyArray<number>} x Contains nibbles of what was valled `IV` or `counter` in some places
 * @param {boolean} final
 *
 * @see Section 2.2.1, Algorithm 3
 */
export function evalLRP(key, plaintexts, x, final) {
	let y = key;
	for (let i = 0; i < x.length; ++i) {
		const p = plaintexts[x[i]];
		y = encryptAesBlock(y, p);
	}

	return final ? encryptAesBlock(y, Buffer.alloc(blockSize)) : y;
}

/**
 * @param {Buffer} key
 * @param {Buffer} plaintext
 * @remarks Spec wants CBC with IV = [0]. We use ECB, since this is the same for a single block.
 */
function encryptAesBlock(key, plaintext) {
	const cipher = crypto.createCipheriv("aes-128-ecb", key, null);
	cipher.setAutoPadding(false);
	const res = cipher.update(plaintext);

	if (cipher.final().byteLength !== 0) {
		throw new Error("ECB mode should not return anything in `cipher.final()`");
	}

	return res;
}

/**
 * @param {Buffer} key
 * @param {Buffer} ciphertext
 * @remarks Spec wants CBC with IV = [0]. We use ECB, since this is the same for a single block.
 */
function decryptAesBlock(key, ciphertext) {
	const decipher = crypto.createDecipheriv("aes-128-ecb", key, null);
	decipher.setAutoPadding(false);
	const res = decipher.update(ciphertext);

	if (decipher.final().byteLength !== 0) {
		throw new Error(
			"ECB mode should not return anything in `decipher.final()`",
		);
	}

	return res;
}

const upper = Buffer.alloc(blockSize, 0x55);
const lower = Buffer.alloc(blockSize, 0xaa);

/**
 * @param {Buffer} key
 * @returns {ReadonlyArray<Buffer>}
 *
 * @see Section 2.1.1.1, Algorithm 1
 */
export function generatePlaintexts(key) {
	const m = 4;
	const numberOfKeys = 1 << m;
	const plaintexts = new Array(numberOfKeys);

	let h = key;
	h = encryptAesBlock(h, upper);
	for (let i = 0; i < numberOfKeys; ++i) {
		plaintexts[i] = encryptAesBlock(h, lower);
		h = encryptAesBlock(h, upper);
	}

	return plaintexts;
}
/**
 * @param {number} q
 * @param {Buffer} key
 * @returns {ReadonlyArray<Buffer>}
 *
 * @see Section 2.1.1.2, Algorithm 2
 */
export function generateUpdatedKeys(q, key) {
	const keys = new Array(q);
	let h = encryptAesBlock(key, lower);
	for (let i = 0; i < q; ++i) {
		keys[i] = encryptAesBlock(h, lower);
		h = encryptAesBlock(h, upper);
	}
	return keys;
}
