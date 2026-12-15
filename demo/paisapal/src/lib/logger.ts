export const logger = {
  debug(message: string, payload?: unknown) {
    console.log(`[paisapal] ${message}`, payload);
  },
};
