import { guardSuite } from '@leyyo/test/vitest';

guardSuite(1, '@leyyo/scanner-clamav', () => import('@leyyo/scanner-clamav'));
