// Token-bucket rate limiting per engagement and per host plus a concurrency cap.

import type { ScopeLimits } from "./policy.ts";

/** Admission result; `release` must be called once when the allowed action completes. */
export type RateLimitAdmission = { kind: "allowed"; release: () => void } | { kind: "denied"; retryAfterMs: number };

interface Bucket {
	tokens: number;
	lastRefill: number;
}

/** Service-wide action budget. One limiter exists per engagement. */
export class RateLimiter {
	private limits: ScopeLimits;
	private engagementBucket: Bucket;
	private hostBuckets = new Map<string, Bucket>();
	private active = 0;
	private readonly now: () => number;

	constructor(limits: ScopeLimits, now: () => number = () => Date.now()) {
		this.limits = { ...limits };
		this.now = now;
		this.engagementBucket = { tokens: Math.max(1, limits.requestsPerSecond), lastRefill: now() };
	}

	/** Applies new policy limits; existing bucket levels are kept and capped to the new capacities. */
	updateLimits(limits: ScopeLimits): void {
		this.limits = { ...limits };
		this.engagementBucket.tokens = Math.min(this.engagementBucket.tokens, Math.max(1, limits.requestsPerSecond));
		for (const [host, bucket] of this.hostBuckets) {
			this.hostBuckets.set(host, {
				tokens: Math.min(bucket.tokens, Math.max(1, limits.perHostPerSecond)),
				lastRefill: bucket.lastRefill,
			});
		}
	}

	/** Tries to admit one action for a host. */
	tryAcquire(host: string): RateLimitAdmission {
		const now = this.now();
		this.refill(this.engagementBucket, this.limits.requestsPerSecond, now);
		let hostBucket = this.hostBuckets.get(host);
		if (hostBucket === undefined) {
			hostBucket = { tokens: Math.max(1, this.limits.perHostPerSecond), lastRefill: now };
			this.hostBuckets.set(host, hostBucket);
		}
		this.refill(hostBucket, this.limits.perHostPerSecond, now);

		let retryAfterMs = 0;
		if (this.engagementBucket.tokens < 1) {
			retryAfterMs = Math.max(
				retryAfterMs,
				((1 - this.engagementBucket.tokens) / this.limits.requestsPerSecond) * 1000,
			);
		}
		if (hostBucket.tokens < 1) {
			retryAfterMs = Math.max(retryAfterMs, ((1 - hostBucket.tokens) / this.limits.perHostPerSecond) * 1000);
		}
		if (this.active >= this.limits.maxConcurrent) retryAfterMs = Math.max(retryAfterMs, 25);
		if (retryAfterMs > 0) return { kind: "denied", retryAfterMs: Math.max(1, Math.ceil(retryAfterMs)) };

		this.engagementBucket.tokens -= 1;
		hostBucket.tokens -= 1;
		this.active += 1;
		let released = false;
		return {
			kind: "allowed",
			release: () => {
				if (released) return;
				released = true;
				this.active -= 1;
			},
		};
	}

	/** Current number of admitted in-flight actions (for tests and diagnostics). */
	get inFlight(): number {
		return this.active;
	}

	private refill(bucket: Bucket, ratePerSecond: number, now: number): void {
		const elapsedSeconds = Math.max(0, (now - bucket.lastRefill) / 1000);
		bucket.tokens = Math.min(Math.max(1, ratePerSecond), bucket.tokens + elapsedSeconds * ratePerSecond);
		bucket.lastRefill = now;
	}
}
