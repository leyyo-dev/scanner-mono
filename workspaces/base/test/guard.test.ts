import { guardSuite } from '@leyyo/test/vitest';

guardSuite(1, '@leyyo/scanner', () => import('@leyyo/scanner'));
