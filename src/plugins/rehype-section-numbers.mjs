import Slugger from 'github-slugger';

const STAGE_PREFIX = /^([PT]\d+)\s+[-–—]\s+/;
const NUMBERED_LEVELS = new Set(['h2', 'h3', 'h4']);

export default function rehypeSectionNumbers() {
	return (tree, file) => {
		if (!file.data?.astro?.frontmatter?.sectionNumbers) return;

		const headings = [];
		collectHeadings(tree, headings);

		// Astro assigns heading IDs after configured rehype plugins run. Preserve the
		// IDs generated from the original text before adding visible section labels.
		const slugger = new Slugger();
		for (const heading of headings) {
			const originalText = textContent(heading);
			heading.properties ??= {};
			if (typeof heading.properties.id !== 'string') {
				let slug = slugger.slug(originalText);
				if (slug.endsWith('-')) slug = slug.slice(0, -1);
				heading.properties.id = slug;
			}
		}

		let section = 0;
		let currentPrefix = '';
		let currentStage = false;
		let subsection = 0;
		let subsubsection = 0;

		for (const heading of headings) {
			if (!NUMBERED_LEVELS.has(heading.tagName)) continue;

			const level = Number(heading.tagName.slice(1));
			if (level === 2) {
				subsection = 0;
				subsubsection = 0;

				const stageMatch = textContent(heading).match(STAGE_PREFIX);
				if (stageMatch) {
					currentPrefix = stageMatch[1];
					currentStage = true;
					removeLeadingText(heading, stageMatch[0].length);
					prependLabel(heading, currentPrefix, true);
				} else {
					currentPrefix = String(++section);
					currentStage = false;
					prependLabel(heading, currentPrefix, false);
				}
				continue;
			}

			if (!currentPrefix) continue;

			if (level === 3) {
				subsection += 1;
				subsubsection = 0;
				prependLabel(heading, `${currentPrefix}.${subsection}`, currentStage);
			} else if (level === 4) {
				subsubsection += 1;
				prependLabel(
					heading,
					`${currentPrefix}.${subsection}.${subsubsection}`,
					currentStage,
				);
			}
		}
	};
}

function collectHeadings(node, output) {
	if (!node || typeof node !== 'object') return;
	if (node.type === 'element' && /^h[1-6]$/.test(node.tagName)) output.push(node);
	for (const child of node.children ?? []) collectHeadings(child, output);
}

function textContent(node) {
	if (!node || typeof node !== 'object') return '';
	if (node.type === 'text') return node.value ?? '';
	if (node.type === 'raw') return '';
	return (node.children ?? []).map(textContent).join('');
}

function removeLeadingText(node, characters) {
	let remaining = characters;

	function remove(current) {
		if (remaining <= 0 || !current || typeof current !== 'object') return;
		if (current.type === 'text') {
			const value = current.value ?? '';
			const count = Math.min(value.length, remaining);
			current.value = value.slice(count);
			remaining -= count;
			return;
		}
		for (const child of current.children ?? []) {
			remove(child);
			if (remaining <= 0) break;
		}
	}

	remove(node);
}

function prependLabel(heading, label, stage) {
	heading.children.unshift(
		{
			type: 'element',
			tagName: 'span',
			properties: {
				className: stage
					? ['section-number', 'section-number-stage']
					: ['section-number'],
			},
			children: [{ type: 'text', value: label }],
		},
		{ type: 'text', value: ' ' },
	);
}
