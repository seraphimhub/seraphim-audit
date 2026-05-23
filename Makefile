.PHONY: test smoke deb apt-repo clean

test:
	python3 -m unittest discover -s tests -p 'test_*.py'

smoke:
	bash scripts/smoke_test.sh

deb:
	bash scripts/build_deb.sh

apt-repo:
	bash scripts/build_local_apt_repo.sh

clean:
	rm -rf build dist .pytest_cache
	find . -type d -name __pycache__ -prune -exec rm -rf {} +

