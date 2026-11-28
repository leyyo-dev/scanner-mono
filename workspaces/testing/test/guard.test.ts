import { guardSuite } from '@leyyo/test/vitest';

guardSuite(1, '@leyyo/scanner-testing', () => import('@leyyo/scanner-testing'));
