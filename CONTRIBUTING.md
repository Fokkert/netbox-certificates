# Development

Python 3.12+ as supported by the selected NetBox release; PostgreSQL 16 and Redis 7.
All fixtures are synthetic. Do not use a production database or real keys.

```shell
git clone --depth 1 --branch v4.7.6 https://github.com/netbox-community/netbox.git .dev/netbox
docker compose build test
docker compose run --rm test python .dev/netbox/netbox/manage.py migrate --no-input
docker compose run --rm test python .dev/netbox/netbox/manage.py check
docker compose run --rm test python .dev/netbox/netbox/manage.py makemigrations --check --dry-run netbox_certificate_manager
docker compose run --rm -e NBCERT_TEST_DATABASE_TEMPLATE=netbox test python .dev/netbox/netbox/manage.py test netbox_certificate_manager.tests --no-input
```

Run the commands sequentially: PostgreSQL cannot clone an active template database.
The compose file publishes no database or Redis ports. Stop it with `docker compose down`.
The configuration in `tests/netbox_configuration.py` is intentionally disposable.

Standalone regressions:

```shell
python -m pip install -r tests/requirements.txt build twine
python -m unittest discover -s tests -p 'test_*.py'
python -m build
python -m twine check dist/*
python scripts/check_package.py
```

Historical regression tests were retained with namespace changes. Assertions
requiring the removed historical migration chain, hidden CA model and group tree
were changed to the explicitly approved independent-schema and native-list contract.
New behavior tests run against real NetBox/PostgreSQL/Redis. No live notification
or remote certificate endpoint is contacted by the tests.
