/** Slashes trimmed in linear time. A regular expression such as `/\/+$/` backtracks
 * quadratically on a long run of slashes not at the end; these never do. */

/** `s` without its trailing slashes. */
export function trimTrailingSlashes(s: string): string {
  let end = s.length;
  while (end > 0 && s.charCodeAt(end - 1) === 47) end--;
  return s.slice(0, end);
}

/** `s` without its leading and trailing slashes. */
export function trimSlashes(s: string): string {
  let start = 0;
  while (start < s.length && s.charCodeAt(start) === 47) start++;
  return trimTrailingSlashes(s.slice(start));
}
