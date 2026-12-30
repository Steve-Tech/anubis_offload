// ==UserScript==
// @name         Anubis Offloader (WebGPU)
// @namespace    https://github.com/Steve-Tech/anubis_offload
// @version      2026-12-30
// @description  Accelerate Anubis' SHA-256 PoW using WebGPU
// @author       Steve-Tech
// @match        *://*/*
// @icon         https://raw.githubusercontent.com/TecharoHQ/anubis/refs/heads/main/docs/static/img/favicon.webp
// @grant        none
// @run-at       document-start
// @updateURL    https://raw.githubusercontent.com/Steve-Tech/anubis_offload/refs/heads/main/tamperscript.user.js
// @downloadURL  https://raw.githubusercontent.com/Steve-Tech/anubis_offload/refs/heads/main/tamperscript.user.js
// @supportURL   https://github.com/Steve-Tech/anubis_offload/issues
// ==/UserScript==

(function () {
	'use strict';

	const MAX_DIFFICULTY = 10;
	const WORKGROUP_SIZE = 256;
	const STEPS_PER_THREAD = 64; // 6 bits = 2 octal digits
	const HASHES_PER_WORKGROUP = WORKGROUP_SIZE * STEPS_PER_THREAD; // 16384 = 2^14
	const LO_LIMIT = 0x40000000; // 2^30 = 10 octal digits
	const HI_LIMIT = 0x8000;     // 2^15 = 5 octal digits

	// FIPS 180-4 SHA-256 initial hash values and round constants
	const SHA256_INIT = new Uint32Array([
		0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
		0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
	]);

	const SHA256_K = new Uint32Array([
		0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
		0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
		0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
		0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
		0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
		0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
		0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
		0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
		0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
		0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
		0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
		0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
		0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
		0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
		0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
		0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
	]);

	function sha256CompressBlock(H, view, byteOffset) {
		const W = new Uint32Array(64);
		for (let i = 0; i < 16; i++) {
			W[i] = view.getUint32(byteOffset + i * 4, false);
		}
		for (let i = 16; i < 64; i++) {
			const w15 = W[i - 15];
			const w2 = W[i - 2];
			const s0 = ((w15 >>> 7) | (w15 << 25)) ^ ((w15 >>> 18) | (w15 << 14)) ^ (w15 >>> 3);
			const s1 = ((w2 >>> 17) | (w2 << 15)) ^ ((w2 >>> 19) | (w2 << 13)) ^ (w2 >>> 10);
			W[i] = (W[i - 16] + s0 + W[i - 7] + s1) >>> 0;
		}

		let a = H[0], b = H[1], c = H[2], d = H[3];
		let e = H[4], f = H[5], g = H[6], h = H[7];

		for (let i = 0; i < 64; i++) {
			const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
			const ch = (e & f) ^ (~e & g);
			const t1 = (h + S1 + ch + SHA256_K[i] + W[i]) >>> 0;
			const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
			const maj = (a & b) ^ (a & c) ^ (b & c);
			const t2 = (S0 + maj) >>> 0;

			h = g;
			g = f;
			f = e;
			e = (d + t1) >>> 0;
			d = c;
			c = b;
			b = a;
			a = (t1 + t2) >>> 0;
		}

		H[0] = (H[0] + a) >>> 0;
		H[1] = (H[1] + b) >>> 0;
		H[2] = (H[2] + c) >>> 0;
		H[3] = (H[3] + d) >>> 0;
		H[4] = (H[4] + e) >>> 0;
		H[5] = (H[5] + f) >>> 0;
		H[6] = (H[6] + g) >>> 0;
		H[7] = (H[7] + h) >>> 0;
	}

	/**
	 * Precompute SHA-256 midstate over all full 64-byte blocks of `data`,
	 * and build the 1- or 2-block padded tail template for a 16-byte nonce.
	 */
	function prepareChallenge(dataStr) {
		const bytes = new TextEncoder().encode(dataStr);
		const dataLen = bytes.length;
		const rem = dataLen & 63;
		const fullLen = dataLen - rem;

		const stateIn = new Uint32Array(SHA256_INIT);
		if (fullLen > 0) {
			const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
			for (let offset = 0; offset < fullLen; offset += 64) {
				sha256CompressBlock(stateIn, view, offset);
			}
		}

		// Nonce is always 16 ASCII bytes: "1" followed by 15 octal digits
		const totalBytes = dataLen + 16;
		const totalBits = totalBytes * 8;
		const bitLenHi = Math.floor(totalBits / 0x100000000) >>> 0;
		const bitLenLo = totalBits >>> 0;

		const numBlocks = (rem + 16 + 1 + 8 <= 64) ? 1 : 2;
		const tailBytes = new Uint8Array(128);
		if (rem > 0) {
			tailBytes.set(bytes.subarray(fullLen), 0);
		}
		tailBytes[rem + 16] = 0x80;

		const tail = new Uint32Array(32);
		const tailView = new DataView(tailBytes.buffer);
		for (let i = 0; i < 32; i++) {
			tail[i] = tailView.getUint32(i * 4, false);
		}
		if (numBlocks === 1) {
			tail[14] = bitLenHi;
			tail[15] = bitLenLo;
		} else {
			tail[30] = bitLenHi;
			tail[31] = bitLenLo;
		}

		return { stateIn, tail, rem, numBlocks, bitLenHi, bitLenLo };
	}

	function difficultyMasks(difficulty) {
		if (difficulty <= 0) return [0, 0];
		if (difficulty < 8) return [(0xffffffff << (32 - difficulty * 4)) >>> 0, 0];
		if (difficulty === 8) return [0xffffffff, 0];
		if (difficulty < 16) return [0xffffffff, (0xffffffff << (32 - (difficulty - 8) * 4)) >>> 0];
		return [0xffffffff, 0xffffffff];
	}

	function workgroupsForDifficulty(difficulty) {
		if (difficulty <= 2) return 1;
		if (difficulty === 3) return 4;
		if (difficulty === 4) return 16;
		if (difficulty === 5) return 64;
		if (difficulty === 6) return 256;
		return 1024;
	}

	const WGSL_SHADER = /* wgsl */ `
struct Params {
	state_in: array<u32, 8>,
	tail: array<u32, 32>,
	base_lo: u32,
	base_hi: u32,
	rem: u32,
	num_blocks: u32,
	mask0: u32,
	mask1: u32,
	bit_len_hi: u32,
	bit_len_lo: u32,
};

struct Result {
	found: atomic<u32>,
	nonce_lo: u32,
	nonce_hi: u32,
	_pad: u32,
	hash: array<u32, 8>,
};

@group(0) @binding(0) var<storage, read> params: Params;
@group(0) @binding(1) var<storage, read_write> result: Result;

fn rotr(x: u32, n: u32) -> u32 {
	return (x >> n) | (x << (32u - n));
}

fn ch(x: u32, y: u32, z: u32) -> u32 {
	return z ^ (x & (y ^ z));
}

fn maj(x: u32, y: u32, z: u32) -> u32 {
	return (x & y) | (z & (x | y));
}

fn ep0(x: u32) -> u32 {
	return rotr(x, 2u) ^ rotr(x, 13u) ^ rotr(x, 22u);
}

fn ep1(x: u32) -> u32 {
	return rotr(x, 6u) ^ rotr(x, 11u) ^ rotr(x, 25u);
}

fn sig0(x: u32) -> u32 {
	return rotr(x, 7u) ^ rotr(x, 18u) ^ (x >> 3u);
}

fn sig1(x: u32) -> u32 {
	return rotr(x, 17u) ^ rotr(x, 19u) ^ (x >> 10u);
}

fn sha256_round(
	a: u32, b: u32, c: u32, d: ptr<function, u32>,
	e: u32, f: u32, g: u32, h: ptr<function, u32>,
	k: u32, w: u32
) {
	let t1 = *h + ep1(e) + ch(e, f, g) + k + w;
	let t2 = ep0(a) + maj(a, b, c);
	*d = *d + t1;
	*h = t1 + t2;
}

fn sha256_compress(state: array<u32, 8>, blk: array<u32, 16>) -> array<u32, 8> {
	var a = state[0];
	var b = state[1];
	var c = state[2];
	var d = state[3];
	var e = state[4];
	var f = state[5];
	var g = state[6];
	var h = state[7];

	var w0 = blk[0];  var w1 = blk[1];  var w2 = blk[2];  var w3 = blk[3];
	var w4 = blk[4];  var w5 = blk[5];  var w6 = blk[6];  var w7 = blk[7];
	var w8 = blk[8];  var w9 = blk[9];  var w10 = blk[10]; var w11 = blk[11];
	var w12 = blk[12]; var w13 = blk[13]; var w14 = blk[14]; var w15 = blk[15];

	// Rounds 0..15
	sha256_round(a, b, c, &d, e, f, g, &h, 0x428a2f98u, w0);
	sha256_round(h, a, b, &c, d, e, f, &g, 0x71374491u, w1);
	sha256_round(g, h, a, &b, c, d, e, &f, 0xb5c0fbcfu, w2);
	sha256_round(f, g, h, &a, b, c, d, &e, 0xe9b5dba5u, w3);
	sha256_round(e, f, g, &h, a, b, c, &d, 0x3956c25bu, w4);
	sha256_round(d, e, f, &g, h, a, b, &c, 0x59f111f1u, w5);
	sha256_round(c, d, e, &f, g, h, a, &b, 0x923f82a4u, w6);
	sha256_round(b, c, d, &e, f, g, h, &a, 0xab1c5ed5u, w7);
	sha256_round(a, b, c, &d, e, f, g, &h, 0xd807aa98u, w8);
	sha256_round(h, a, b, &c, d, e, f, &g, 0x12835b01u, w9);
	sha256_round(g, h, a, &b, c, d, e, &f, 0x243185beu, w10);
	sha256_round(f, g, h, &a, b, c, d, &e, 0x550c7dc3u, w11);
	sha256_round(e, f, g, &h, a, b, c, &d, 0x72be5d74u, w12);
	sha256_round(d, e, f, &g, h, a, b, &c, 0x80deb1feu, w13);
	sha256_round(c, d, e, &f, g, h, a, &b, 0x9bdc06a7u, w14);
	sha256_round(b, c, d, &e, f, g, h, &a, 0xc19bf174u, w15);

	// Rounds 16..31
	w0  = w0  + sig0(w1)  + w9  + sig1(w14); sha256_round(a, b, c, &d, e, f, g, &h, 0xe49b69c1u, w0);
	w1  = w1  + sig0(w2)  + w10 + sig1(w15); sha256_round(h, a, b, &c, d, e, f, &g, 0xefbe4786u, w1);
	w2  = w2  + sig0(w3)  + w11 + sig1(w0);  sha256_round(g, h, a, &b, c, d, e, &f, 0x0fc19dc6u, w2);
	w3  = w3  + sig0(w4)  + w12 + sig1(w1);  sha256_round(f, g, h, &a, b, c, d, &e, 0x240ca1ccu, w3);
	w4  = w4  + sig0(w5)  + w13 + sig1(w2);  sha256_round(e, f, g, &h, a, b, c, &d, 0x2de92c6fu, w4);
	w5  = w5  + sig0(w6)  + w14 + sig1(w3);  sha256_round(d, e, f, &g, h, a, b, &c, 0x4a7484aau, w5);
	w6  = w6  + sig0(w7)  + w15 + sig1(w4);  sha256_round(c, d, e, &f, g, h, a, &b, 0x5cb0a9dcu, w6);
	w7  = w7  + sig0(w8)  + w0  + sig1(w5);  sha256_round(b, c, d, &e, f, g, h, &a, 0x76f988dau, w7);
	w8  = w8  + sig0(w9)  + w1  + sig1(w6);  sha256_round(a, b, c, &d, e, f, g, &h, 0x983e5152u, w8);
	w9  = w9  + sig0(w10) + w2  + sig1(w7);  sha256_round(h, a, b, &c, d, e, f, &g, 0xa831c66du, w9);
	w10 = w10 + sig0(w11) + w3  + sig1(w8);  sha256_round(g, h, a, &b, c, d, e, &f, 0xb00327c8u, w10);
	w11 = w11 + sig0(w12) + w4  + sig1(w9);  sha256_round(f, g, h, &a, b, c, d, &e, 0xbf597fc7u, w11);
	w12 = w12 + sig0(w13) + w5  + sig1(w10); sha256_round(e, f, g, &h, a, b, c, &d, 0xc6e00bf3u, w12);
	w13 = w13 + sig0(w14) + w6  + sig1(w11); sha256_round(d, e, f, &g, h, a, b, &c, 0xd5a79147u, w13);
	w14 = w14 + sig0(w15) + w7  + sig1(w12); sha256_round(c, d, e, &f, g, h, a, &b, 0x06ca6351u, w14);
	w15 = w15 + sig0(w0)  + w8  + sig1(w13); sha256_round(b, c, d, &e, f, g, h, &a, 0x14292967u, w15);

	// Rounds 32..47
	w0  = w0  + sig0(w1)  + w9  + sig1(w14); sha256_round(a, b, c, &d, e, f, g, &h, 0x27b70a85u, w0);
	w1  = w1  + sig0(w2)  + w10 + sig1(w15); sha256_round(h, a, b, &c, d, e, f, &g, 0x2e1b2138u, w1);
	w2  = w2  + sig0(w3)  + w11 + sig1(w0);  sha256_round(g, h, a, &b, c, d, e, &f, 0x4d2c6dfcu, w2);
	w3  = w3  + sig0(w4)  + w12 + sig1(w1);  sha256_round(f, g, h, &a, b, c, d, &e, 0x53380d13u, w3);
	w4  = w4  + sig0(w5)  + w13 + sig1(w2);  sha256_round(e, f, g, &h, a, b, c, &d, 0x650a7354u, w4);
	w5  = w5  + sig0(w6)  + w14 + sig1(w3);  sha256_round(d, e, f, &g, h, a, b, &c, 0x766a0abbu, w5);
	w6  = w6  + sig0(w7)  + w15 + sig1(w4);  sha256_round(c, d, e, &f, g, h, a, &b, 0x81c2c92eu, w6);
	w7  = w7  + sig0(w8)  + w0  + sig1(w5);  sha256_round(b, c, d, &e, f, g, h, &a, 0x92722c85u, w7);
	w8  = w8  + sig0(w9)  + w1  + sig1(w6);  sha256_round(a, b, c, &d, e, f, g, &h, 0xa2bfe8a1u, w8);
	w9  = w9  + sig0(w10) + w2  + sig1(w7);  sha256_round(h, a, b, &c, d, e, f, &g, 0xa81a664bu, w9);
	w10 = w10 + sig0(w11) + w3  + sig1(w8);  sha256_round(g, h, a, &b, c, d, e, &f, 0xc24b8b70u, w10);
	w11 = w11 + sig0(w12) + w4  + sig1(w9);  sha256_round(f, g, h, &a, b, c, d, &e, 0xc76c51a3u, w11);
	w12 = w12 + sig0(w13) + w5  + sig1(w10); sha256_round(e, f, g, &h, a, b, c, &d, 0xd192e819u, w12);
	w13 = w13 + sig0(w14) + w6  + sig1(w11); sha256_round(d, e, f, &g, h, a, b, &c, 0xd6990624u, w13);
	w14 = w14 + sig0(w15) + w7  + sig1(w12); sha256_round(c, d, e, &f, g, h, a, &b, 0xf40e3585u, w14);
	w15 = w15 + sig0(w0)  + w8  + sig1(w13); sha256_round(b, c, d, &e, f, g, h, &a, 0x106aa070u, w15);

	// Rounds 48..63
	w0  = w0  + sig0(w1)  + w9  + sig1(w14); sha256_round(a, b, c, &d, e, f, g, &h, 0x19a4c116u, w0);
	w1  = w1  + sig0(w2)  + w10 + sig1(w15); sha256_round(h, a, b, &c, d, e, f, &g, 0x1e376c08u, w1);
	w2  = w2  + sig0(w3)  + w11 + sig1(w0);  sha256_round(g, h, a, &b, c, d, e, &f, 0x2748774cu, w2);
	w3  = w3  + sig0(w4)  + w12 + sig1(w1);  sha256_round(f, g, h, &a, b, c, d, &e, 0x34b0bcb5u, w3);
	w4  = w4  + sig0(w5)  + w13 + sig1(w2);  sha256_round(e, f, g, &h, a, b, c, &d, 0x391c0cb3u, w4);
	w5  = w5  + sig0(w6)  + w14 + sig1(w3);  sha256_round(d, e, f, &g, h, a, b, &c, 0x4ed8aa4au, w5);
	w6  = w6  + sig0(w7)  + w15 + sig1(w4);  sha256_round(c, d, e, &f, g, h, a, &b, 0x5b9cca4fu, w6);
	w7  = w7  + sig0(w8)  + w0  + sig1(w5);  sha256_round(b, c, d, &e, f, g, h, &a, 0x682e6ff3u, w7);
	w8  = w8  + sig0(w9)  + w1  + sig1(w6);  sha256_round(a, b, c, &d, e, f, g, &h, 0x748f82eeu, w8);
	w9  = w9  + sig0(w10) + w2  + sig1(w7);  sha256_round(h, a, b, &c, d, e, f, &g, 0x78a5636fu, w9);
	w10 = w10 + sig0(w11) + w3  + sig1(w8);  sha256_round(g, h, a, &b, c, d, e, &f, 0x84c87814u, w10);
	w11 = w11 + sig0(w12) + w4  + sig1(w9);  sha256_round(f, g, h, &a, b, c, d, &e, 0x8cc70208u, w11);
	w12 = w12 + sig0(w13) + w5  + sig1(w10); sha256_round(e, f, g, &h, a, b, c, &d, 0x90befffau, w12);
	w13 = w13 + sig0(w14) + w6  + sig1(w11); sha256_round(d, e, f, &g, h, a, b, &c, 0xa4506cebu, w13);
	w14 = w14 + sig0(w15) + w7  + sig1(w12); sha256_round(c, d, e, &f, g, h, a, &b, 0xbef9a3f7u, w14);
	w15 = w15 + sig0(w0)  + w8  + sig1(w13); sha256_round(b, c, d, &e, f, g, h, &a, 0xc67178f2u, w15);

	return array<u32, 8>(
		state[0] + a,
		state[1] + b,
		state[2] + c,
		state[3] + d,
		state[4] + e,
		state[5] + f,
		state[6] + g,
		state[7] + h
	);
}

@compute @workgroup_size(${WORKGROUP_SIZE})
fn mine(@builtin(global_invocation_id) global_id: vec3<u32>) {
	if (atomicLoad(&result.found) != 0u) {
		return;
	}

	let gid = global_id.x;
	let lo_base = params.base_lo + (gid << 6u);
	let hi = params.base_hi;

	// Pack "1" + 15 octal digits (16 ASCII bytes = 4 big-endian u32 words)
	let nw0 = 0x31303030u
		| (((hi >> 12u) & 7u) << 16u)
		| (((hi >> 9u) & 7u) << 8u)
		| ((hi >> 6u) & 7u);
	let nw1 = 0x30303030u
		| (((hi >> 3u) & 7u) << 24u)
		| ((hi & 7u) << 16u)
		| (((lo_base >> 27u) & 7u) << 8u)
		| ((lo_base >> 24u) & 7u);
	let nw2 = 0x30303030u
		| (((lo_base >> 21u) & 7u) << 24u)
		| (((lo_base >> 18u) & 7u) << 16u)
		| (((lo_base >> 15u) & 7u) << 8u)
		| ((lo_base >> 12u) & 7u);
	let nw3_prefix = 0x30303030u
		| (((lo_base >> 9u) & 7u) << 24u)
		| (((lo_base >> 6u) & 7u) << 16u);

	let state_in = params.state_in;
	let rem = params.rem;
	let mask0 = params.mask0;
	let mask1 = params.mask1;

	if (rem == 0u) {
		// Fast path: challenge length is a multiple of 64 bytes (standard Anubis)
		let bit_hi = params.bit_len_hi;
		let bit_lo = params.bit_len_lo;

		for (var step = 0u; step < ${STEPS_PER_THREAD}u; step += 1u) {
			let nw3 = nw3_prefix | (((step >> 3u) & 7u) << 8u) | (step & 7u);
			let digest = sha256_compress(state_in, array<u32, 16>(
				nw0, nw1, nw2, nw3,
				0x80000000u, 0u, 0u, 0u,
				0u, 0u, 0u, 0u,
				0u, 0u, bit_hi, bit_lo
			));

			if (((digest[0] & mask0) == 0u) && ((digest[1] & mask1) == 0u)) {
				if (atomicExchange(&result.found, 1u) == 0u) {
					result.nonce_lo = lo_base | step;
					result.nonce_hi = hi;
					result.hash[0] = digest[0];
					result.hash[1] = digest[1];
					result.hash[2] = digest[2];
					result.hash[3] = digest[3];
					result.hash[4] = digest[4];
					result.hash[5] = digest[5];
					result.hash[6] = digest[6];
					result.hash[7] = digest[7];
				}
				return;
			}
		}
	} else {
		// General path: arbitrary challenge length (1 or 2 tail blocks)
		let wi = rem >> 2u;
		let bs = (rem & 3u) << 3u;
		let num_blocks = params.num_blocks;

		for (var step = 0u; step < ${STEPS_PER_THREAD}u; step += 1u) {
			let nw3 = nw3_prefix | (((step >> 3u) & 7u) << 8u) | (step & 7u);
			var blk = params.tail;

			if (bs == 0u) {
				blk[wi] = nw0;
				blk[wi + 1u] = nw1;
				blk[wi + 2u] = nw2;
				blk[wi + 3u] = nw3;
			} else {
				let inv = 32u - bs;
				blk[wi] = blk[wi] | (nw0 >> bs);
				blk[wi + 1u] = (nw0 << inv) | (nw1 >> bs);
				blk[wi + 2u] = (nw1 << inv) | (nw2 >> bs);
				blk[wi + 3u] = (nw2 << inv) | (nw3 >> bs);
				blk[wi + 4u] = blk[wi + 4u] | (nw3 << inv);
			}

			var digest = sha256_compress(state_in, array<u32, 16>(
				blk[0], blk[1], blk[2], blk[3],
				blk[4], blk[5], blk[6], blk[7],
				blk[8], blk[9], blk[10], blk[11],
				blk[12], blk[13], blk[14], blk[15]
			));

			if (num_blocks == 2u) {
				digest = sha256_compress(digest, array<u32, 16>(
					blk[16], blk[17], blk[18], blk[19],
					blk[20], blk[21], blk[22], blk[23],
					blk[24], blk[25], blk[26], blk[27],
					blk[28], blk[29], blk[30], blk[31]
				));
			}

			if (((digest[0] & mask0) == 0u) && ((digest[1] & mask1) == 0u)) {
				if (atomicExchange(&result.found, 1u) == 0u) {
					result.nonce_lo = lo_base | step;
					result.nonce_hi = hi;
					result.hash[0] = digest[0];
					result.hash[1] = digest[1];
					result.hash[2] = digest[2];
					result.hash[3] = digest[3];
					result.hash[4] = digest[4];
					result.hash[5] = digest[5];
					result.hash[6] = digest[6];
					result.hash[7] = digest[7];
				}
				return;
			}
		}
	}
}
`;

	const PARAMS_U32_COUNT = 48; // 8 state_in + 32 tail + 8 scalars = 192 bytes
	const RESULT_U32_COUNT = 12; // found, nonce_lo, nonce_hi, _pad, 8 hash = 48 bytes
	const ZERO_RESULT = new Uint32Array(RESULT_U32_COUNT);

	class WebGPUMiner {
		constructor() {
			this._initPromise = null;
			this._gpu = null;
			this._queue = Promise.resolve();
		}

		async _init() {
			if (this._gpu) return this._gpu;
			if (!navigator.gpu) {
				throw new Error("WebGPU is not available in this browser/context");
			}

			const adapter = await navigator.gpu.requestAdapter({ powerPreference: "high-performance" });
			if (!adapter) {
				throw new Error("No WebGPU adapter found");
			}

			const device = await adapter.requestDevice();
			device.lost.then(() => {
				this._gpu = null;
				this._initPromise = null;
			});

			const shaderModule = device.createShaderModule({ code: WGSL_SHADER });
			if (typeof shaderModule.getCompilationInfo === "function") {
				const info = await shaderModule.getCompilationInfo();
				const errors = info.messages.filter(m => m.type === "error");
				if (errors.length > 0) {
					throw new Error("WGSL compilation failed: " + errors.map(e => `${e.lineNum}:${e.linePos} ${e.message}`).join("; "));
				}
			}

			const pipeline = await device.createComputePipelineAsync({
				layout: "auto",
				compute: {
					module: shaderModule,
					entryPoint: "mine",
				},
			});

			const paramsBuf = device.createBuffer({
				size: PARAMS_U32_COUNT * 4,
				usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST,
			});

			const resultBuf = device.createBuffer({
				size: RESULT_U32_COUNT * 4,
				usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC | GPUBufferUsage.COPY_DST,
			});

			const readbackBuf = device.createBuffer({
				size: RESULT_U32_COUNT * 4,
				usage: GPUBufferUsage.MAP_READ | GPUBufferUsage.COPY_DST,
			});

			const bindGroup = device.createBindGroup({
				layout: pipeline.getBindGroupLayout(0),
				entries: [
					{ binding: 0, resource: { buffer: paramsBuf } },
					{ binding: 1, resource: { buffer: resultBuf } },
				],
			});

			this._gpu = { device, pipeline, paramsBuf, resultBuf, readbackBuf, bindGroup };
			return this._gpu;
		}

		_getGPU() {
			if (!this._initPromise) {
				this._initPromise = this._init().catch(err => {
					this._initPromise = null;
					this._gpu = null;
					throw err;
				});
			}
			return this._initPromise;
		}

		mine(data, difficulty) {
			// Serialize GPU dispatches so concurrent calls don't overwrite shared buffers
			const task = this._queue.then(() => this._mineSerialized(data, difficulty));
			this._queue = task.catch(() => {});
			return task;
		}

		async _mineSerialized(data, difficulty) {
			if (difficulty >= MAX_DIFFICULTY) {
				throw new Error(`Implausibly high difficulty (${difficulty}), bailing out`);
			}

			const start = performance.now();
			const { device, pipeline, paramsBuf, resultBuf, readbackBuf, bindGroup } = await this._getGPU();

			const { stateIn, tail, rem, numBlocks, bitLenHi, bitLenLo } = prepareChallenge(data);
			const [mask0, mask1] = difficultyMasks(difficulty);
			const workgroups = workgroupsForDifficulty(difficulty);
			const batchSize = workgroups * HASHES_PER_WORKGROUP;

			const paramsData = new Uint32Array(PARAMS_U32_COUNT);
			paramsData.set(stateIn, 0);
			paramsData.set(tail, 8);
			paramsData[42] = rem;
			paramsData[43] = numBlocks;
			paramsData[44] = mask0;
			paramsData[45] = mask1;
			paramsData[46] = bitLenHi;
			paramsData[47] = bitLenLo;

			device.queue.writeBuffer(resultBuf, 0, ZERO_RESULT);

			let baseLo = 0;
			let baseHi = 0;
			let totalHashes = 0;

			while (true) {
				paramsData[40] = baseLo;
				paramsData[41] = baseHi;
				device.queue.writeBuffer(paramsBuf, 0, paramsData);

				const encoder = device.createCommandEncoder();
				const pass = encoder.beginComputePass();
				pass.setPipeline(pipeline);
				pass.setBindGroup(0, bindGroup);
				pass.dispatchWorkgroups(workgroups);
				pass.end();
				encoder.copyBufferToBuffer(resultBuf, 0, readbackBuf, 0, RESULT_U32_COUNT * 4);
				device.queue.submit([encoder.finish()]);

				totalHashes += batchSize;

				let out;
				await readbackBuf.mapAsync(GPUMapMode.READ);
				try {
					out = new Uint32Array(readbackBuf.getMappedRange()).slice();
				} finally {
					readbackBuf.unmap();
				}

				if (out[0] !== 0) {
					const nonceLo = out[1];
					const nonceHi = out[2];
					const nonceStr = "1" + nonceHi.toString(8).padStart(5, "0") + nonceLo.toString(8).padStart(10, "0");
					const nonce = Number(nonceStr);

					let hash = "";
					for (let i = 0; i < 8; i++) {
						hash += out[4 + i].toString(16).padStart(8, "0");
					}

					const durationMs = performance.now() - start;
					const rate = durationMs > 0 ? Math.round((totalHashes / durationMs) * 1000) : 0;
					console.log(`[anubis_offload] WebGPU computed ${totalHashes} hashes in ${Math.round(durationMs)}ms (${rate} H/s)`);

					return { nonce, hash, totalHashes, durationMs };
				}

				baseLo += batchSize;
				if (baseLo >= LO_LIMIT) {
					baseLo -= LO_LIMIT;
					baseHi += 1;
					if (baseHi >= HI_LIMIT) {
						throw new Error("Exhausted WebGPU nonce search space");
					}
				}
			}
		}
	}

	const miner = new WebGPUMiner();

	// Expose helper when running in a local test/benchmark harness if desired
	if (typeof window !== "undefined" && window.__ANUBIS_OFFLOAD_EXPORT__) {
		window.__ANUBIS_OFFLOAD__ = { miner, prepareChallenge, difficultyMasks, WGSL_SHADER };
	}

	function hook_proto(clazz, method_name, hook_impl) {
		const orig_impl = clazz.prototype[method_name];

		// can't use arrow syntax because we need "this"
		clazz.prototype[method_name] = function () {
			return hook_impl(this, orig_impl.bind(this), arguments);
		};
	}

	const ANUBIS_KEYS = new Set(["data", "difficulty", "nonce", "threads"]);
	function looks_like_anubis_pow(message) {
		if (!message || typeof message !== "object") return false;
		const keys = Object.keys(message);
		if (keys.length !== ANUBIS_KEYS.size) return false;
		if (!keys.every(k => ANUBIS_KEYS.has(k))) return false;
		if (typeof message.data !== "string") return false;
		if (typeof message.difficulty !== "number") return false;
		if (typeof message.nonce !== "number") return false;
		if (typeof message.threads !== "number") return false;
		return true;
	}

	const pendingChallenges = new Map();

	if (typeof window !== "undefined" && typeof window.Worker === "function") {
		hook_proto(window.Worker, "postMessage", (that, orig, [message, options]) => {
			if (!looks_like_anubis_pow(message)) {
				return orig(message, options);
			}

			// Synchronously fall back if WebGPU is unavailable or difficulty is out of range
			if (!navigator.gpu || message.difficulty < 1 || message.difficulty >= MAX_DIFFICULTY) {
				return orig(message, options);
			}

			const key = `${message.data}\0${message.difficulty}`;
			let entry = pendingChallenges.get(key);

			if (!entry) {
				entry = { calls: [], settled: false, failed: false };
				pendingChallenges.set(key, entry);

				console.log("[anubis_offload] detected anubis PoW message:", message);
				miner.mine(message.data, message.difficulty).then(({ nonce, hash }) => {
					entry.settled = true;
					pendingChallenges.delete(key);

					const res = {
						hash,
						data: message.data,
						difficulty: message.difficulty,
						nonce,
					};
					console.log("[anubis_offload] WebGPU PoW result:", res);

					try {
						that.dispatchEvent(new MessageEvent("message", { data: res }));
					} catch (_) {
						if (typeof that.onmessage === "function") {
							that.onmessage({ data: res });
						}
					}
				}).catch(err => {
					console.warn("[anubis_offload] WebGPU mining failed, falling back to JS workers:", err);
					entry.failed = true;
					entry.settled = true;
					pendingChallenges.delete(key);

					for (const call of entry.calls) {
						call.orig(call.message, call.options);
					}
				});
			}

			if (entry.failed) {
				return orig(message, options);
			}
			if (!entry.settled) {
				entry.calls.push({ orig, message, options });
			}
		});
	}
})();
