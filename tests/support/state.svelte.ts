/** Props a test can change while the component stays mounted. */
export function reactive<T extends object>(value: T): T {
  const props = $state(value);
  return props;
}
