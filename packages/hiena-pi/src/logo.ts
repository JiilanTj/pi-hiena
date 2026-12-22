// ANSI half-block rendering of the Pi-Hiena logo emblem (docs/hiena/assets/pi-hiena.svg).

const PALETTE: Record<string, readonly [number, number, number]> = {
	K: [10, 9, 9],
	B: [70, 146, 196],
	b: [45, 95, 127],
	C: [250, 137, 108],
	c: [179, 95, 78],
	Y: [249, 188, 91],
	y: [184, 134, 62],
	W: [234, 228, 227],
	L: [189, 183, 185],
	G: [143, 138, 142],
	k: [74, 68, 71],
};

// 24 columns x 16 pixel rows sampled from the emblem crop (x110-435, y84-322 of the 512px render).
const LOGO_GRID: readonly string[] = [
	"KKKKKKKKKKKKKKKKKKKKKKKK",
	"KKKKKKKKKKKKKKKGKKKKKKKK",
	"KcCCCCCCCCCCCcLLLKKKKKKK",
	"KcCCCCCCCCCCCCGkWkKKKKKK",
	"KcCCCCCCCCCcKkkkLWGKKKKK",
	"KbBBBkKKKcCCckkGWWWLkKKK",
	"KbBBBkKKKcCCCkWLWWkGLKKK",
	"KbBBBkKKKcCCCKGWWWLGWGkK",
	"KbBBBBbbbkKKkkkkLWWLWWkK",
	"KbBBBBBBBKKKcYYyKGLkkGkK",
	"KbBBBBBBBKKKcYYyKGGkkKKK",
	"KbBBBbkkkKKKcYYykkKKKKKK",
	"KbBBBbKKKKKKcYYyKKKKKKKK",
	"KbBBBbKKKKKKcYYyKKKKKKKK",
	"KbBBBkKKKKKKcYYyKKKKKKKK",
	"KKKKKKKKKKKKKKKKKKKKKKKK",
];

function halfBlock(top: readonly [number, number, number], bottom: readonly [number, number, number]): string {
	return `\x1b[38;2;${top[0]};${top[1]};${top[2]}m\x1b[48;2;${bottom[0]};${bottom[1]};${bottom[2]}m▀`;
}

/** Eight truecolor terminal rows (24 cells wide) showing the Pi-Hiena emblem. */
export const HIENA_LOGO_ANSI_LINES: readonly string[] = (() => {
	const lines: string[] = [];
	for (let y = 0; y < LOGO_GRID.length; y += 2) {
		const topRow = LOGO_GRID[y] ?? "";
		const bottomRow = LOGO_GRID[Math.min(LOGO_GRID.length - 1, y + 1)] ?? "";
		let line = "";
		for (let x = 0; x < topRow.length; x++) {
			const top = PALETTE[topRow[x] ?? "K"] ?? [10, 9, 9];
			const bottom = PALETTE[bottomRow[x] ?? "K"] ?? [10, 9, 9];
			line += halfBlock(top, bottom);
		}
		lines.push(`${line}\x1b[0m`);
	}
	return lines;
})();
