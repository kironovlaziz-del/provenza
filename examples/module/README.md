# An example module

A note about each agent: API routes, a table with a migration, and a section on
the agent's page. What each part is: [docs/modules.md](../../docs/modules.md).

Pack and sign it, then install it on a server you try things on:

```bash
pip wheel --no-deps -w /tmp/example examples/module
python tools/module_package.py /tmp/example/provenza_example-0.1.0-py3-none-any.whl \
  --console examples/module/console --add LICENSE --out /tmp/example

openssl genpkey -algorithm ed25519 -out /tmp/example/key.pem      # yours: keep it off servers
openssl pkey -in /tmp/example/key.pem -pubout -out /tmp/example/publisher.pem
f=/tmp/example/provenza-example-0.1.0.tar.gz
openssl pkeyutl -sign -rawin -inkey /tmp/example/key.pem -in $f -out $f.sig

sudo provenza module trust /tmp/example/publisher.pem
sudo provenza module add $f
```
