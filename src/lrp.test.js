// @ts-check
import { describe, it } from "node:test";
import { expect } from "expect";

import * as cmac from "./cmac.js";
import * as api from "./index.js";
import * as lrp from "./lrp.js";

import testData from "./lrp.test.json" with { type: "json" };

const hex = s => Buffer.from(s.replaceAll("-", ""), "hex");

describe("algorithm 1 - generatePlaintexts", async () => {
	it("matches test vectors", async () => {
		// test vectors derived from section 3.1
		const baseKey = hex("56-78-26-B8-DA-8E-76-84-32-A9-54-8D-BE-4A-A3-A0");
		const actual = lrp.generatePlaintexts(baseKey);
		expect(actual).toStrictEqual([
			hex("AC-20-D3-9F-53-41-FE-98-DF-CA-21-DA-86-BA-79-14"),
			hex("90-7D-A0-3D-67-24-49-16-69-15-E4-56-3E-08-9D-6D"),
			hex("92-FA-A8-B8-78-CC-D5-0C-63-13-DB-59-09-9D-CC-E8"),
			hex("37-2F-A1-3D-D4-3E-FD-41-98-59-DC-BC-FC-EF-FB-F8"),
			hex("5F-E2-E4-68-95-8B-6B-05-C8-A0-34-F3-38-23-CF-1B"),
			hex("AB-75-E2-FA-6D-CC-BA-A0-4E-85-D0-7F-B9-4E-ED-28"),
			hex("AC-05-BC-DA-C4-4B-14-BF-FD-F8-90-74-98-69-53-89"),
			hex("0A-F9-75-ED-75-29-42-D7-56-A8-A9-7C-78-C0-9C-D8"),
			hex("4F-58-AF-B5-7C-AD-5F-E1-6C-03-3F-9D-F5-B5-B3-FE"),
			hex("56-98-D7-B5-F5-95-66-14-D5-7B-5A-18-B9-B8-81-0E"),
			hex("5A-C8-CF-BA-77-F7-C6-A6-13-48-AF-B9-2B-11-95-CA"),
			hex("01-2D-66-10-89-16-E2-9A-86-E8-81-46-A1-04-7D-3A"),
			hex("25-F8-F9-25-46-DB-A8-65-11-91-46-FC-9B-26-0B-CA"),
			hex("BE-9E-E4-4F-C4-2D-8C-73-C6-5E-2B-6D-0B-24-54-EB"),
			hex("37-D7-34-A5-1C-07-6E-B8-03-BD-53-0E-17-EB-87-DC"),
			hex("71-B4-44-AF-25-7A-93-21-53-11-D7-58-DD-33-32-47"),
		]);
	});
});

describe("algorithm 2 - generateUpdatedKeys", async () => {
	it("matches test vectors", async () => {
		// test vectors derived from section 3.1
		const baseKey = hex("56-78-26-B8-DA-8E-76-84-32-A9-54-8D-BE-4A-A3-A0");
		const actual = lrp.generateUpdatedKeys(3, baseKey);
		expect(actual).toStrictEqual([
			hex("16-3D-14-ED-24-ED-93-53-73-56-8E-C5-21-E9-6C-F4"),
			hex("1C-51-9C-00-02-08-B9-5A-39-A6-5D-B0-58-32-71-88"),
			hex("FE-30-AB-50-46-7E-61-78-3B-FE-6B-5E-05-60-16-0E"),
		]);
	});
});

describe("algorithm 3 - evalLRP", async () => {
	it("should correctly extract nibbles 0", async () => {
		const actual = lrp.deriveNibbleArray(lrp.parseNibbleNumber("1359", "hex"));
		expect(actual).toStrictEqual([1, 3, 5, 9]);
	});

	it("should correctly extract nibbles 1", async () => {
		const actual = lrp.deriveNibbleArray(
			lrp.parseNibbleNumber("1F0B7C0DB12889CA436CABB78BE42F9", "hex"),
		);
		expect(actual).toStrictEqual([
			0x1, 0xf, 0x0, 0xb, 0x7, 0xc, 0x0, 0xd, 0xb, 0x1, 0x2, 0x8, 0x8, 0x9, 0xc,
			0xa, 0x4, 0x3, 0x6, 0xc, 0xa, 0xb, 0xb, 0x7, 0x8, 0xb, 0xe, 0x4, 0x2, 0xf,
			0x9,
		]);
	});

	it("should correctly extract nibbles 2", async () => {
		const actual = lrp.deriveNibbleArray(
			lrp.parseNibbleNumber("0CACAE327B04E870A3151E967", "hex"),
		);
		expect(actual).toStrictEqual([
			0x0, 0xc, 0xa, 0xc, 0xa, 0xe, 0x3, 0x2, 0x7, 0xb, 0x0, 0x4, 0xe, 0x8, 0x7,
			0x0, 0xa, 0x3, 0x1, 0x5, 0x1, 0xe, 0x9, 0x6, 0x7,
		]);
	});

	it("should correctly extract nibbles 3", async () => {
		const actual = lrp.deriveNibbleArray(
			lrp.parseNibbleNumber("0335137B5641EFA4F176836A65F0F49", "hex"),
		);

		expect(actual).toStrictEqual([
			0x0, 0x3, 0x3, 0x5, 0x1, 0x3, 0x7, 0xb, 0x5, 0x6, 0x4, 0x1, 0xe, 0xf, 0xa,
			0x4, 0xf, 0x1, 0x7, 0x6, 0x8, 0x3, 0x6, 0xa, 0x6, 0x5, 0xf, 0x0, 0xf, 0x4,
			0x9,
		]);
	});

	it("matches test vectors - base case", async () => {
		const key = hex("56-78-26-B8-DA-8E-76-84-32-A9-54-8D-BE-4A-A3-A0");

		const updatedKeys = lrp.generateUpdatedKeys(3, key);

		const iv = "1359";
		const finalize = true;
		const updatedKey = 2;

		const actual = lrp.evalLRP(
			updatedKeys[updatedKey],
			lrp.generatePlaintexts(key),
			lrp.deriveNibbleArray(lrp.parseNibbleNumber(iv, "hex")),
			finalize,
		);
		expect(actual).toStrictEqual(
			hex("1B-A2-C0-C5-78-99-6B-C4-97-DD-18-1C-68-85-A9-DD"),
		);
	});

	for (let testIndex = 0; testIndex < testData.evalLRP.length; ++testIndex) {
		await it(`matches test vector ${testIndex}`, () => {
			const tv = testData.evalLRP[testIndex];
			const key = hex(tv.key);
			const updatedKeys = lrp.generateUpdatedKeys(tv.updatedKey + 1, key);
			const iv = lrp.parseNibbleNumber(tv.iv, "hex");
			const actual = lrp.evalLRP(
				updatedKeys[tv.updatedKey],
				lrp.generatePlaintexts(key),
				lrp.deriveNibbleArray(iv),
				tv.finalize,
			);
			expect(actual).toStrictEqual(hex(tv.res));
		});
	}
});

describe("algorithm 4 - LRICB", async () => {
	it("should match test vector - base case", async () => {
		const key = hex("E0C4935FF0C254CD2CEF8FDDC32460CF");

		const updatedKeys = lrp.generateUpdatedKeys(3, key);

		const iv = "C3315DBF";
		const addPadding = true;
		const updatedKey = 0;

		const pt = hex("012D7F1653CAF6503C6AB0C1010E8CB0");

		const actual = lrp.encrypt(
			updatedKeys[updatedKey],
			pt,
			lrp.generatePlaintexts(key),
			lrp.parseNibbleNumber(iv, "hex"),
			addPadding,
		);
		expect(actual).toStrictEqual(
			hex("FCBBACAA4F29182464F99DE41085266F480E863E487BAAF687B43ED1ECE0D623"),
		);
	});

	for (let testIndex = 0; testIndex < testData.LRICB.length; ++testIndex) {
		await it(`matches test vector ${testIndex}`, () => {
			const tv = testData.LRICB[testIndex];
			const key = hex(tv.key);
			const actual = lrp.encrypt(
				lrp.generateUpdatedKeys(1, key)[0],
				hex(tv.pt),
				lrp.generatePlaintexts(key),
				lrp.parseNibbleNumber(tv.iv, "hex"),
				tv.addPadding,
			);
			expect(actual).toStrictEqual(hex(tv.ct));
		});
	}
});

describe("algorithm 5 - LRICB decrypt", async () => {
	it("should decrypt encrypted data", async () => {
		const key = hex("E0C4935FF0C254CD2CEF8FDDC32460CF");
		const updatedKeys = lrp.generateUpdatedKeys(3, key);
		const iv = "C3315DBF";
		const pt = hex("012D7F1653CAF6503C6AB0C1010E8CB0");

		// Encrypt
		const ct = lrp.encrypt(
			updatedKeys[0],
			pt,
			lrp.generatePlaintexts(key),
			lrp.parseNibbleNumber(iv, "hex"),
			true,
		);

		// Decrypt
		const decrypted = lrp.decrypt(
			updatedKeys[0],
			ct,
			lrp.generatePlaintexts(key),
			lrp.parseNibbleNumber(iv, "hex"),
			true,
		);

		expect(decrypted).toStrictEqual(pt);
	});

	it("rejects padding that is longer than one block", async () => {
		const key = hex("E0C4935FF0C254CD2CEF8FDDC32460CF");
		const kPrime = lrp.generateUpdatedKeys(1, key)[0];
		const plaintexts = lrp.generatePlaintexts(key);
		const iv = "C3315DBF";

		// 0x80 sits in the second to last block, the last block is all 0x00.
		// Padding Method 2 never produces this, the 0x80 is always in the last block.
		const pt = Buffer.concat([
			Buffer.alloc(15, 0x41),
			Buffer.from([0x80]),
			Buffer.alloc(16),
		]);
		const ct = lrp.encrypt(
			kPrime,
			pt,
			plaintexts,
			lrp.parseNibbleNumber(iv, "hex"),
			false,
		);

		expect(() =>
			lrp.decrypt(
				kPrime,
				ct,
				plaintexts,
				lrp.parseNibbleNumber(iv, "hex"),
				true,
			),
		).toThrow("Invalid padding");
	});

	for (let testIndex = 0; testIndex < testData.LRICB.length; ++testIndex) {
		await it(`decrypt matches test vector ${testIndex}`, () => {
			const tv = testData.LRICB[testIndex];
			const key = hex(tv.key);
			const ct = hex(tv.ct);
			const expectedPt = hex(tv.pt);

			const decrypted = lrp.decrypt(
				lrp.generateUpdatedKeys(1, key)[0],
				ct,
				lrp.generatePlaintexts(key),
				lrp.parseNibbleNumber(tv.iv, "hex"),
				tv.addPadding,
			);

			expect(decrypted).toStrictEqual(expectedPt);
		});
	}
});

describe("algorithm 6 - CMAC", async () => {
	for (let testIndex = 0; testIndex < testData.cmac.length; ++testIndex) {
		await it(`matches test vector ${testIndex}`, () => {
			const tv = testData.cmac[testIndex];
			const key = hex(tv.key);
			const message = hex(tv.message);

			const plaintexts = lrp.generatePlaintexts(key);
			const updatedKeys = lrp.generateUpdatedKeys(1, key);

			const actual = cmac.lrpCmac(updatedKeys[0], plaintexts, message);
			expect(actual).toStrictEqual(hex(tv.mac));
		});
	}

	it("throws when the message is not a Buffer", async () => {
		const key = hex("E0C4935FF0C254CD2CEF8FDDC32460CF");
		const plaintexts = lrp.generatePlaintexts(key);
		const kPrime = lrp.generateUpdatedKeys(1, key)[0];

		expect(() =>
			// @ts-expect-error passing a hex string instead of a Buffer
			cmac.lrpCmac(kPrime, plaintexts, "BBD5B85772C7"),
		).toThrow(TypeError);
	});
});

describe("package entry point", async () => {
	it("exposes everything needed to encrypt and decrypt", async () => {
		const key = hex("E0C4935FF0C254CD2CEF8FDDC32460CF");
		const plaintexts = api.generatePlaintexts(key);
		const kPrime = api.generateUpdatedKeys(1, key)[0];
		const pt = hex("012D7F1653CAF6503C6AB0C1010E8CB0");

		const ct = api.encrypt(
			kPrime,
			pt,
			plaintexts,
			{ value: 0xc3315dbfn, widthInNibbles: 8 },
			true,
		);
		expect(ct).toStrictEqual(
			hex("FCBBACAA4F29182464F99DE41085266F480E863E487BAAF687B43ED1ECE0D623"),
		);

		const decrypted = api.decrypt(
			kPrime,
			ct,
			plaintexts,
			{ value: 0xc3315dbfn, widthInNibbles: 8 },
			true,
		);
		expect(decrypted).toStrictEqual(pt);
	});
});
