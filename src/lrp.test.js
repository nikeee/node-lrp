// @ts-check
import { describe, it } from "node:test";
import { expect } from "expect";

import * as lrp from "./lrp.js";

const hex = s => Buffer.from(s.replaceAll("-", ""), "hex");

describe("algorithm 1 - generatePlaintexts", async () => {
	// test vectors derived from section 3.1
	const k = hex("3A-92-AA-06-40-F2-6A-E9-2F-81-99-36-52-F0-05-18");

	it("smoke test", async () => {
		const actual = lrp.generatePlaintexts(k);
		expect(actual).not.toBe(null);
		expect(actual).not.toBe(undefined);
	});
});
describe("algorithm 2 - generateUpdatedKeys", async () => {});
describe("algorithm 3 - evalLRP", async () => {});
