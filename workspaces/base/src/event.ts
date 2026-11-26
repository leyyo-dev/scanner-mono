/** Reads the events of scanning services as the transports hand them over; internal to the package. */
class ScannerEventToolImpl {
  /**
   * The event as an object: a JSON string (the body of an SQS message, of an HTTP request) is
   * parsed, anything else is given back as it is. A string that is not JSON is `undefined`: it is
   * no event of a scanning service.
   */
  parse(event: unknown): unknown {
    if (typeof event !== 'string') {
      return event;
    }
    try {
      return JSON.parse(event) as unknown;
    } catch {
      return undefined;
    }
  }
}

/** Parses the events of scanning services once, for `ScannerBase.verdictOf` and `scanners.receive`. */
export const scannerEventTool = new ScannerEventToolImpl();
