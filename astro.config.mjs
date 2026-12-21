// @ts-check
import { defineConfig } from 'astro/config';
import mdx from '@astrojs/mdx';
import { remarkAlert } from "remark-github-blockquote-alert";

import sitemap from '@astrojs/sitemap';

import metaTags from 'astro-meta-tags';
import rehypeSectionNumbers from './src/plugins/rehype-section-numbers.mjs';

// https://astro.build/config
export default defineConfig({
    site: 'https://towerofhanoi.it',
    build: {
        assets: 'assets',
    },
    integrations: [mdx(), sitemap(), metaTags()],
    markdown: {
        shikiConfig: {
          theme: 'vitesse-dark',
        },
        remarkPlugins: [remarkAlert],
        rehypePlugins: [rehypeSectionNumbers],
      },
});
