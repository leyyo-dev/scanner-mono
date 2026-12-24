/**
 * The params of the package's errors that tell the inside of the service: the code that catches
 * an error reads them and the log writes them, but no caller gets them (`internalParams` of
 * `@ErrorDef`), so an answer names no connection, no driver and no raw reply of the scanner
 * (clamd's `answer`). The `reason` stays. A service that wants more in its answer turns the error
 * into its own.
 */
export const SCANNER_INTERNAL_PARAMS: readonly string[] = ['connection', 'driver', 'answer'];
