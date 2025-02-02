// @ts-check
import * as crypto from "node:crypto";

const blockSize = 16;

/**
 * @param {Buffer} iv
 * @returns {Buffer}
 */
export function createIvNibbles(iv) {
	const nibbles = Buffer.allocUnsafe(iv.byteLength * 2);
	for (let i = 0; i < iv.byteLength; ++i) {
        const offset = i * 2;
		nibbles[offset] = (iv[i] >> 4) & 0b1111;
		nibbles[offset + 1] = iv[i] & 0b1111;
	}
	return nibbles;
}

/**
 * @param {Buffer} key
 * @param {Buffer} block
 * @param {number} counter
 * @param {number} counterSize
 */
function encryptBlock(key, block, counter, counterSize) {
	if (block.byteLength !== blockSize) {
		throw new Error(
			`\`block\` must be exaclty one block size (${blockSize} bytes) wide.`,
		);
	}

	const nibbles = createCounterNibbles(counter, counterSize);
	const y = evalLRP(key, nibbles, true);
	return encryptAesBlock(y, block);
}

/**
 * @param {Buffer} key
 * @param {Buffer} pieces
 * @param {boolean} final
 *
 * @see Section 2.2.1, Algorithm 3
 */
export function evalLRP(key, pieces, final) {
	const plaintexts = generatePlaintexts(key);
	let y = key;
	for (let i = 0; i < pieces.length; ++i) {
		const p = plaintexts[pieces[i]];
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
