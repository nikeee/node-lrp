// @ts-check
import { describe, it } from "node:test";
import { expect } from "expect";

import * as lrp from "./lrp.js";

describe("algorithm 1 - generatePlaintexts", async () => {
	// test vectors derived from section 3.1
	const k = Buffer.from(
		"56-78-26-B8-DA-8E-76-84-32-A9-54-8D-BE-4A-A3-A0".replaceAll("-", ""),
		"hex",
	);

	it("smoke test", async () => {
		const actual = lrp.generatePlaintexts(k);
		expect(actual).not.toBe(null);
		expect(actual).not.toBe(undefined);
	});
});
describe("algorithm 2 - generateUpdatedKeys", async () => {});
describe("algorithm 3 - evalLRP", async () => {});
