import { describe, expect, it } from "vitest";
import { RateLimiter } from "../src/index.ts";

describe("RateLimiter", () => {
	it("admits initial burst, denies past the rate, and reports retryAfterMs", () => {
		let now = 1_000;
		const limiter = new RateLimiter({ requestsPerSecond: 1, perHostPerSecond: 1, maxConcurrent: 10 }, () => now);
		const first = limiter.tryAcquire("a.test");
		expect(first.kind).toBe("allowed");
		const second = limiter.tryAcquire("a.test");
		expect(second.kind).toBe("denied");
		if (second.kind === "denied") expect(second.retryAfterMs).toBeGreaterThan(900);
		now += 1000;
		const third = limiter.tryAcquire("a.test");
		expect(third.kind).toBe("allowed");
	});

	it("enforces per-host budgets independently and the concurrency cap", () => {
		let now = 0;
		const limiter = new RateLimiter({ requestsPerSecond: 100, perHostPerSecond: 1, maxConcurrent: 2 }, () => now);
		const a = limiter.tryAcquire("a.test");
		expect(a.kind).toBe("allowed");
		const b = limiter.tryAcquire("b.test");
		expect(b.kind).toBe("allowed");
		const c = limiter.tryAcquire("c.test");
		expect(c.kind).toBe("denied");
		if (a.kind === "allowed") a.release();
		if (a.kind === "allowed") a.release();
		expect(limiter.inFlight).toBe(1);
		if (b.kind === "allowed") b.release();
		expect(limiter.inFlight).toBe(0);
		now += 1000;
		const d = limiter.tryAcquire("a.test");
		expect(d.kind).toBe("allowed");
		if (d.kind === "allowed") d.release();
	});

	it("refills tokens based on elapsed time and honors updated limits", () => {
		let now = 0;
		const limiter = new RateLimiter({ requestsPerSecond: 2, perHostPerSecond: 2, maxConcurrent: 5 }, () => now);
		const one = limiter.tryAcquire("a.test");
		const two = limiter.tryAcquire("a.test");
		expect(one.kind).toBe("allowed");
		expect(two.kind).toBe("allowed");
		if (one.kind === "allowed") one.release();
		if (two.kind === "allowed") two.release();
		expect(limiter.tryAcquire("a.test").kind).toBe("denied");
		now += 500;
		const three = limiter.tryAcquire("a.test");
		expect(three.kind).toBe("allowed");
		if (three.kind === "allowed") three.release();
		limiter.updateLimits({ requestsPerSecond: 1, perHostPerSecond: 1, maxConcurrent: 1 });
		expect(limiter.tryAcquire("a.test").kind).toBe("denied");
	});
});
