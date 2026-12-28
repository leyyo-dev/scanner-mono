import { Config, Field } from '@leyyo/core';
import { FQN } from '../leyyo/namespace.ts';

/** The FQN of `ScannerConfig`. */
export const SCANNER_CONFIG = FQN.of('ScannerConfig');

/**
 * The settings of every scanner connection of the process, `SCANNER_*`: operations force the open
 * at start without code. It wins over the same key of a connection's own config
 * (`SCANNER_CLAMAV_EAGER`) and over its `.configure(...)`.
 */
@Config(SCANNER_CONFIG, { prefix: 'SCANNER' })
export class ScannerConfig {
  /**
   * `SCANNER_EAGER`: every scanner connection opens at start; `false` leaves every one for its
   * first scan. When unset each connection's own `eager` decides (off by default, on for the memory
   * scanner: a connection opens on its first scan).
   */
  @Field('boolean | undefined')
  eager: boolean | undefined;
}
