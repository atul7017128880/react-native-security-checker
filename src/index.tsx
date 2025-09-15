import SecurityChecker from './NativeSecurityChecker';

export function multiply(a: number, b: number): number {
  return SecurityChecker.multiply(a, b);
}
