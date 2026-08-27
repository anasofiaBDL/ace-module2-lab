function isSafeExpression (code) {
  const forbiddenKeywords = /constructor|__proto__|prototype|process|global|globalThis|module|require|exec|spawn|Function|eval|Object|Reflect|Proxy|Symbol|import|export/
  if (forbiddenKeywords.test(code)) {
    return false
  }

  const stringRegex = /"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'|`(?:[^`\\]|\\.)*`/g
  const strippedCode = code.replace(stringRegex, '""')

  const escapeRegex = /\\(x|u|[0-7])/i
  if (escapeRegex.test(strippedCode)) {
    return false
  }

  const bracketAccessRegex = /([a-zA-Z0-9_$\]\)])\s*\[/
  if (bracketAccessRegex.test(strippedCode)) {
    return false
  }

  return true
}

const tests = [
  // Legitimate normal inputs
  { code: '{"productId": 12,"quantity": 10000,"customerReference": ["PO0000001.2", "SM20180105|042"],"couponCode": "pes[Bh.u*t"}', expected: true },
  { code: '{"hello": "world", "foo": 42, "bar": [false, true]}', expected: true },
  { code: '{ "productId: 28', expected: true },
  
  // Legitimate challenge inputs (must be allowed so challenges can be solved)
  { code: '(function dos() { while(true); })()', expected: true },
  { code: '/((a+)+)b/.test("aaaaaaaaaaaaaaaaaaaaaaaaaaaaa")', expected: true },

  // Malicious escape payloads
  { code: 'this.constructor.constructor("return process")().exit()', expected: false },
  { code: 'this["constructor"]["constructor"]("return process")().exit()', expected: false },
  { code: 'this[\'constructor\'].constructor(\'return process\')()', expected: false },
  { code: 'this["con" + "structor"]', expected: false },
  { code: 'this["\\x63\\x6f\\x6e\\x73\\x74\\x72\\x75\\x63\\x74\\x6f\\x72"]', expected: false },
  { code: 'this["\\u0063\\u006f\\x6e\\x73\\x74\\x72\\x75\\x63\\x74\\x6f\\x72"]', expected: false },
  { code: '(()=>{}).constructor("return process")()', expected: false },
  { code: '[].constructor.constructor("return process")()', expected: false },
  { code: 'Reflect.get(this, "constructor")', expected: false },
  { code: 'Object.keys(this)', expected: false },
  { code: 'import("child_process")', expected: false }
];

let failed = false;
for (const [index, t] of tests.entries()) {
  const result = isSafeExpression(t.code);
  if (result !== t.expected) {
    console.error(`Test ${index} failed! Input: ${t.code}`);
    console.error(`Expected: ${t.expected}, Got: ${result}`);
    failed = true;
  } else {
    console.log(`Test ${index} passed.`);
  }
}

if (failed) {
  process.exit(1);
} else {
  console.log("All validation tests passed successfully!");
}
