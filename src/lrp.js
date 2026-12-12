// @ts-check
import * as crypto from "node:crypto";

const blockSize = 16;

/**
 * @typedef {{
 *   value: bigint,
 *   widthInNibbles: number,
 * }} NibbleNumber
 */

/**
 * @param {NibbleNumber} value
 * @returns {ReadonlyArray<number>}
 */
export function deriveNibbleArray({ value, widthInNibbles }) {
	const res = new Array(widthInNibbles);
	for (let i = res.length - 1; i >= 0; --i) {
		res[i] = Number(value & 0b1111n);
		value >>= 4n;
	}
	return res;
}

/**
 * @param {string} value
 * @param {"hex"} encoding Only hex is supported.
 * @returns {NibbleNumber}
 */
export function parseNibbleNumber(value, encoding) {
	if (encoding !== "hex") {
		throw new Error('Only "hex" encoding is supported.');
	}
	return {
		value: BigInt(`0x${value}`),
		widthInNibbles: value.length,
	};
}

/**
 * @param {Buffer} kPrime
 * @param {ReadonlyArray<Buffer>} plaintexts
 * @param {NibbleNumber} counter
 * @param {Buffer} block
 */
function encryptBlock(kPrime, plaintexts, block, counter) {
	if (block.byteLength !== blockSize) {
		throw new Error(
			`\`block\` must be exaclty one block size (${blockSize} bytes) wide.`,
		);
	}

	const x = deriveNibbleArray(counter);
	const y = evalLRP(kPrime, plaintexts, x, true);
	return encryptAesBlock(y, block);
}

/**
 * @param {Buffer} kPrime
 * @param {Buffer} data
 * @param {ReadonlyArray<Buffer>} plaintexts
 * @param {NibbleNumber} counter
 * @param {boolean} addPadding
 *
 * @returns {Buffer}
 *
 * @remarks Section 2.3.1, Algorithm 4
 */
export function encrypt(kPrime, data, plaintexts, counter, addPadding) {
	let dataToEncrypt = data;

	if (addPadding) {
		const dataToPad = Buffer.concat([data, Buffer.from([0x80])]);
		const paddingLength = blockSize - (dataToPad.byteLength % blockSize);
		dataToEncrypt =
			paddingLength === blockSize
				? dataToPad
				: Buffer.concat([dataToPad, Buffer.alloc(paddingLength)]);
	} else {
		if (dataToEncrypt.byteLength % blockSize !== 0) {
			throw new Error(
				"`dataToEncrypt` is not a multiple of the block length and there is no padding to be applied. This can not happen.",
			);
		}
	}

	const blockCount = (dataToEncrypt.length / blockSize) | 0;

	const result = [];

	for (let blockIndex = 0; blockIndex < blockCount; ++blockIndex) {
		const block = dataToEncrypt.subarray(
			blockIndex * blockSize,
			(blockIndex + 1) * blockSize,
		);

		const ciphertext = encryptBlock(kPrime, plaintexts, block, counter);
		++counter.value;

		result.push(ciphertext);
	}

	return Buffer.concat(result);
}

/**
 * @param {Buffer} key
 * @param {ReadonlyArray<Buffer>} plaintexts
 * @param {ReadonlyArray<number>} x Contains nibbles of what was valled `IV` or `counter` in some places
 * @param {boolean} final
 * @returns {Buffer<ArrayBuffer>}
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

/**
 * @param {Buffer} kPrime
 * @param {ReadonlyArray<Buffer>} plaintexts
 * @param {Buffer} block
 * @param {NibbleNumber} counter
 */
function decryptBlock(kPrime, plaintexts, block, counter) {
	if (block.byteLength !== blockSize) {
		throw new Error(
			`\`block\` must be exaclty one block size (${blockSize} bytes) wide.`,
		);
	}

	const x = deriveNibbleArray(counter);
	const y = evalLRP(kPrime, plaintexts, x, true);
	return decryptAesBlock(y, block);
}

/**
 * @param {Buffer} kPrime
 * @param {Buffer} data
 * @param {ReadonlyArray<Buffer>} plaintexts
 * @param {NibbleNumber} counter
 * @param {boolean} removePadding
 *
 * @returns {Buffer}
 *
 * @remarks Section 2.3.2, Algorithm 5
 */
export function decrypt(kPrime, data, plaintexts, counter, removePadding) {
	if (data.byteLength % blockSize !== 0) {
		throw new Error(
			"`data` must be a multiple of the block length for decryption.",
		);
	}

	const blockCount = (data.length / blockSize) | 0;
	const result = [];

	for (let blockIndex = 0; blockIndex < blockCount; ++blockIndex) {
		const block = data.subarray(
			blockIndex * blockSize,
			(blockIndex + 1) * blockSize,
		);

		const plaintext = decryptBlock(kPrime, plaintexts, block, counter);
		++counter.value;

		result.push(plaintext);
	}

	let decrypted = Buffer.concat(result);

	if (removePadding) {
		// Remove padding according to Padding Method 2 of ISO/IEC 9797-1
		// Find the 0x80 byte from the end, it has to be in the last block
		const lastBlockStart = decrypted.length - blockSize;
		let paddingStart = decrypted.length - 1;
		while (paddingStart >= lastBlockStart && decrypted[paddingStart] === 0x00) {
			paddingStart--;
		}

		if (paddingStart >= lastBlockStart && decrypted[paddingStart] === 0x80) {
			decrypted = decrypted.subarray(0, paddingStart);
		} else {
			throw new Error("Invalid padding");
		}
	}

	return decrypted;
}
