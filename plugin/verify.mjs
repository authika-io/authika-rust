// Exercise the real guest ABI without granting imports or loading untrusted modules.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const module = new WebAssembly.Module(readFileSync(
  "target/wasm32-unknown-unknown/release/examples/minimal.wasm"
));
assert.deepEqual(WebAssembly.Module.imports(module), []);
const guest = new WebAssembly.Instance(module, {}).exports;
assert.equal(guest.authika_api(), 1);
assert.equal(guest.authika_transform(-1), -1);
assert.equal(guest.authika_transform(4097), -1);
for (const realm of ["east", "west"]) {
  const input = Buffer.from("\x01\x02\x02\x07address\x03\x00lab\x05realm\x04\x00" + realm);
  const buffer = new Uint8Array(guest.memory.buffer, guest.authika_input(), input.length);
  buffer.set(input);
  assert.equal(guest.authika_transform(input.length - 1), -1);
  const size = guest.authika_transform(input.length);
  const output = Buffer.from(guest.memory.buffer, guest.authika_output(), size);
  assert.deepEqual(output, Buffer.from("\x01\x02\x01\x05realm\x04\x00" + realm));
}
