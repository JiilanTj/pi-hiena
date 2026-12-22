import { type Component, HStack, ScrollView, type ScrollViewScrollbar, VStack } from "@earendil-works/pi-tui";

/** Fixed width and minimum terminal width for the optional right-hand side panel. */
export const SIDE_PANEL_WIDTH = 44;
export const SIDE_PANEL_MIN_TERMINAL_WIDTH = 110;

export interface ChatViewportOptions {
	readonly document: Component;
	readonly pendingMessages: Component;
	readonly status: Component;
	readonly editor: Component;
	readonly footer: Component;
	readonly widgetsAbove?: Component;
	readonly widgetsBelow?: Component;
	readonly sidebar?: Component;
	readonly sidebarVisible?: () => boolean;
	readonly sidebarWidth?: number;
	readonly scrollbar?: ScrollViewScrollbar;
	readonly scrollbarTrackStyle?: (text: string) => string;
	readonly scrollbarThumbStyle?: (text: string) => string;
}

export interface ChatViewport {
	readonly root: Component;
	readonly transcript: ScrollView;
}

/** Shared fullscreen transcript and fixed input-dock layout. */
export function createChatViewport(options: ChatViewportOptions): ChatViewport {
	const transcript = new ScrollView(options.document, {
		follow: "end",
		primary: true,
		overscroll: "chain",
		scrollbar: options.scrollbar ?? "auto",
		...(options.scrollbarTrackStyle === undefined ? {} : { scrollbarTrackStyle: options.scrollbarTrackStyle }),
		...(options.scrollbarThumbStyle === undefined ? {} : { scrollbarThumbStyle: options.scrollbarThumbStyle }),
	});
	const dock = new VStack([
		{ component: options.pendingMessages, shrink: 1, minSize: 0 },
		{ component: options.status, shrink: 1, minSize: 0 },
		...(options.widgetsAbove === undefined ? [] : [{ component: options.widgetsAbove, shrink: 1, minSize: 0 }]),
		{ component: options.editor, shrink: 1, minSize: 3 },
		...(options.widgetsBelow === undefined ? [] : [{ component: options.widgetsBelow, shrink: 1, minSize: 0 }]),
		{ component: options.footer, shrink: 1, minSize: 0 },
	]);
	const main = new VStack([
		{ component: transcript, basis: 0, grow: 1, shrink: 1, minSize: 1 },
		{ component: dock, basis: "auto", grow: 0, shrink: 1, minSize: 1 },
	]);
	if (options.sidebar === undefined) return { transcript, root: main };
	const sidebarWidth = options.sidebarWidth ?? SIDE_PANEL_WIDTH;
	return {
		transcript,
		root: new HStack([
			{ component: main, basis: 0, grow: 1, shrink: 1, minSize: 20 },
			{
				component: options.sidebar,
				basis: sidebarWidth,
				grow: 0,
				shrink: 0,
				minSize: sidebarWidth,
				maxSize: sidebarWidth,
				visible: (viewport) =>
					(options.sidebarVisible?.() ?? true) &&
					viewport.width >= SIDE_PANEL_MIN_TERMINAL_WIDTH &&
					viewport.width > sidebarWidth + 40,
			},
		]),
	};
}
