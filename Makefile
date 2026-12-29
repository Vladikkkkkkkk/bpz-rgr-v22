# Команди аудиту РГР (варіант 22). Передбачають, що код цілі лежить у target/WebGoat.
-include .env
export

TARGET := target/WebGoat
VULN_JAR ?= webgoat-2023.8.jar
FIXED_JAR ?= $(TARGET)/target/webgoat-2023.8.jar
REPORTS := reports

.PHONY: docker-test live-test up down sast sca secrets scan sbom test gate clean

up:            ## Зібрати й підняти ізольований стенд (Docker)
	docker compose build
	docker compose up -d webgoat-vuln webgoat-fixed

down:          ## Зупинити стенд
	docker compose --profile test down -v

docker-test:   ## Ізоляція + регресія F1-F6 до/після всередині Docker-мережі
	docker compose --profile test run --rm tester

$(REPORTS):
	mkdir -p $(REPORTS)

sast: $(REPORTS) ## Статичний аналіз (Semgrep) з власними правилами контролю доступу
	semgrep --config ci/semgrep/access-control.yml --config p/java --config p/owasp-top-ten \
	        --sarif --output $(REPORTS)/semgrep.sarif $(TARGET)/src || true
	semgrep --config ci/semgrep/access-control.yml --config p/java \
	        --json --output $(REPORTS)/semgrep.json $(TARGET)/src || true

sca: $(REPORTS)  ## Аналіз складу ПЗ (OWASP Dependency-Check)
	cd $(TARGET) && mvn -q org.owasp:dependency-check-maven:check \
	        -DfailBuildOnCVSS=11 -Dformats=HTML,JSON \
	        -DoutputDirectory=../../$(REPORTS)/dependency-check || true

secrets: $(REPORTS) ## Сканування секретів (gitleaks)
	gitleaks detect --source $(TARGET) --config ci/gitleaks.toml \
	        --report-format sarif --report-path $(REPORTS)/gitleaks.sarif --no-git || true

scan: sast sca secrets ## Повний автоматизований аналіз

sbom: $(REPORTS)  ## Згенерувати CycloneDX SBOM
	cd $(TARGET) && mvn -q org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom \
	        -DoutputFormat=json -DoutputName=../../$(REPORTS)/sbom && \
	        cp ../../$(REPORTS)/sbom.json ../../sbom/sbom.json || true

test:          ## Живий регресійний тест (потрібні jar: вихідний і з виправленнями)
	bash tests/live/ci-live-regression.sh $(VULN_JAR) $(FIXED_JAR)

gate:          ## Критерій проходження конвеєра
	python3 ci/gate.py --reports $(REPORTS)

clean:
	rm -rf $(REPORTS)

live-test:     ## Живий регресійний тест F1-F6 (потрібні запущені стенди на 18080/28080)
	python3 tests/live/regression_live.py http://127.0.0.1:18080 vulnerable
	python3 tests/live/regression_live.py http://127.0.0.1:28080 fixed
