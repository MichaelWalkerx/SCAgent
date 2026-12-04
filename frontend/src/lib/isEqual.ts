// rc-util 5.44.4 将不同字段共享的同一个空数组误报为循环引用。
// 这里只跟踪当前递归分支中的对象对，共享引用不等于循环引用。
export default function isEqual(left: unknown, right: unknown, shallow = false): boolean {
  const activePairs = new WeakMap<object, WeakSet<object>>()

  function compare(a: unknown, b: unknown, level = 1): boolean {
    if (a === b) return true
    if (!a || !b || typeof a !== 'object' || typeof b !== 'object') return false
    if (shallow && level > 1) return false

    const paired = activePairs.get(a)
    if (paired?.has(b)) return false
    if (paired) paired.add(b)
    else activePairs.set(a, new WeakSet([b]))

    try {
      if (Array.isArray(a) || Array.isArray(b)) {
        if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false
        return a.every((value, index) => compare(value, b[index], level + 1))
      }
      const aRecord = a as Record<string, unknown>
      const bRecord = b as Record<string, unknown>
      const keys = Object.keys(aRecord)
      if (keys.length !== Object.keys(bRecord).length) return false
      return keys.every((key) => Object.prototype.hasOwnProperty.call(bRecord, key) && compare(aRecord[key], bRecord[key], level + 1))
    } finally {
      paired?.delete(b)
    }
  }

  return compare(left, right)
}
