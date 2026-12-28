# Contributing to quenvelt

Bug reports, results from other Proxmox VE versions and pull requests are welcome.

## Report a problem

Open an issue with your Proxmox VE version, the roles of the account and the paths they are
set on, and what `quenvelt` said. There is a form for it. Take out addresses, host names, user
names, guest names and secrets first.

Please send code as a pull request, not in an issue. Only a pull request asks you to sign the
agreement below.

## Send a change

1. For anything bigger than a small fix, open an issue first, so that no work is wasted.
2. Keep it small: Python 3.9 or later, standard library only, one file.
3. `quenvelt` must only read. Apart from the login, it may send nothing but GET requests.
4. A new way in needs proof: try it on a Proxmox VE of your own, once with the rights it needs
   and once with one of them missing, and say in the pull request what happened.
5. Add a test that fails without your change, and run `python3 -m unittest`. This takes a few
   minutes. See [below](#write-a-test) for an example.
6. Send only what you wrote yourself. Do not copy code from other projects, even open source
   ones. If you think it is needed, ask in an issue first.

Test only on systems that you own or are allowed to test.

## Add a way

`vm_ways` and `container_ways` in `quenvelt.py` are a good place to start reading. Each way is a
call of `way(text, *privileges, only=condition)`. The first one in `vm_ways`, the guest agent, shows
all that is needed: it looks at the privileges and the settings of the guest, and adds a condition
for what it cannot find out. If in doubt, add a condition. The answer must never promise something
that the server refuses.

## Write a test

You need no server for this. `Fake` in `test_quenvelt.py` takes the privileges on each path and the
answers of the server, and refuses every other request like a real node. `guest(100)` is a virtual
machine that runs on the node `one`. Put the test into a class there, such as `Guests`. This one is
for the guest agent, once with the privilege and once without it:

```python
def test_the_agent_takes_its_privilege(self):
    answers = {
        "/cluster/resources": [guest(100)],
        "/nodes/one/qemu/100/config": {"agent": 1},
    }
    for more, count in (["VM.GuestAgent.Unrestricted"], 1), ([], 0):
        server = Fake({"/vms/100": ["VM.Audit", *more]}, answers=answers)
        report = quenvelt.examine(server, "bob@pve")
        self.assertEqual(len(report["guests"][0]["ways"]), count)
```

`how(ways)` gives only the texts of the ways. If groups, roles or pools matter, use `Cluster`, which
works out the privileges from the permissions. `python3 -m unittest -k agent` runs only the tests
with `agent` in their name.

## Contributor License Agreement

Before your first pull request can be merged, you need to agree to the
[Contributor License Agreement](CLA.md). A comment on the pull request will show you how.
You do this once, unless the agreement changes.

In short: you keep your copyright. The public version that your change is merged into is
under the GPL, and that version stays under the GPL. You also allow the owner of the project,
and anyone who takes it over later, to use your change under other terms, including commercial
ones and in versions that are not public, without asking again. The agreement also covers
patents of yours that your change would infringe. This helps to pay for the work on the
project. This is only a summary; the agreement itself is what counts.

If your employer may own what you write, ask them first. If they want to sign themselves, or
if you are under 18, open an issue before you send code.
