# SBOM (CycloneDX)

Склад ПЗ цілі формується плагіном CycloneDX під час конвеєра (`make sbom` або стадія
`SBOM` у `.github/workflows/security.yml`):

```bash
cd target/WebGoat
mvn org.cyclonedx:cyclonedx-maven-plugin:makeAggregateBom -DoutputFormat=json
```

Результат зберігається як `sbom/sbom.json` і додається до Додатків звіту. SBOM потрібен для:
- простежуваності залежностей (java-jwt, jjwt, jose4j, xstream, guava, commons-* тощо);
- звірки з результатами SCA (Dependency-Check) — які компоненти мають відомі CVE;
- підпису артефактів ланцюга постачання (рекомендація Р5).

> Файл `sbom.json` згенерується під час прогону конвеєра — тут лишається слот.
