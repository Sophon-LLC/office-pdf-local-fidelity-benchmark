# Baseline Verification Report — Office & PDF Local Fidelity Benchmark (`v1.0.0`)

> **ReadTheDocs Mirror**: [Home](../index.md) · [Master Forensic Matrix](../MASTER_FORENSIC_MATRIX.md) · [Source Markdown on GitHub](https://github.com/Sophon-LLC/office-pdf-local-fidelity-benchmark/blob/main/results/BASELINE-REPORT.md)

- **Total Synthetic Fixtures**: `25` (`8` PDF + `6` DOCX + `6` XLSX + `5` PPTX)
- **Verification Result**: **`25 / 25` PASS**
- **Host CLI Cross-Validators**: `qpdf=True`, `pdftotext=True`, `gs=True`, `soffice=True`

| ID | Format | Category | Bytes | Key Verification Outcome | Status |
| --- | :---: | --- | ---: | --- | :---: |
| `PDF-01` | `PDF` | `privacy-cropbox-leak` | `695` | leak=True, canaries=['SYNTH-CANARY-CROPBOX-7319'], qpdf_clean=True | PASS |
| `PDF-02` | `PDF` | `privacy-overlay-redaction-leak` | `686` | leak=True, canaries=['SYNTH-CANARY-OVERLAY-9942'], qpdf_clean=True | PASS |
| `PDF-03` | `PDF` | `privacy-clean-redaction-control` | `670` | leak=False, canaries=none, qpdf_clean=True | PASS |
| `PDF-04` | `PDF` | `form-unflattened-state` | `988` | leak=True, canaries=['SYNTH-CANARY-FORMVALUE-4410'], qpdf_clean=True | PASS |
| `PDF-05` | `PDF` | `form-flattened-control` | `648` | leak=False, canaries=none, qpdf_clean=True | PASS |
| `PDF-06` | `PDF` | `privacy-metadata-leak` | `1200` | leak=True, canaries=['SYNTH-CANARY-AUTHOR-8821'], qpdf_clean=True | PASS |
| `PDF-07` | `PDF` | `page-structure-5p` | `1894` | leak=False, canaries=none, qpdf_clean=True | PASS |
| `PDF-08` | `PDF` | `compression-baseline` | `5052` | leak=False, canaries=none, qpdf_clean=True | PASS |
| `DOCX-01` | `DOCX` | `typography-headings` | `-` | opc_valid=True, xml_parts=6, soffice_pdf=3315.8ms | PASS |
| `DOCX-02` | `DOCX` | `collaboration-revisions` | `-` | opc_valid=True, xml_parts=7, soffice_pdf=1032.7ms | PASS |
| `DOCX-03` | `DOCX` | `tables-gridspan` | `-` | opc_valid=True, xml_parts=6, soffice_pdf=1040.1ms | PASS |
| `DOCX-04` | `DOCX` | `i18n-cjk-rtl` | `-` | opc_valid=True, xml_parts=6, soffice_pdf=1096.4ms | PASS |
| `DOCX-05` | `DOCX` | `pagination-headers` | `-` | opc_valid=True, xml_parts=7, soffice_pdf=1060.0ms | PASS |
| `DOCX-06` | `DOCX` | `metadata-custom-props` | `-` | opc_valid=True, xml_parts=7, soffice_pdf=1016.6ms | PASS |
| `XLSX-01` | `XLSX` | `formulas-core` | `-` | opc_valid=True, xml_parts=6, soffice_pdf=1070.9ms | PASS |
| `XLSX-02` | `XLSX` | `formulas-multisheet` | `-` | opc_valid=True, xml_parts=7, soffice_pdf=1039.6ms | PASS |
| `XLSX-03` | `XLSX` | `i18n-sharedstrings` | `-` | opc_valid=True, xml_parts=7, soffice_pdf=1031.0ms | PASS |
| `XLSX-04` | `XLSX` | `styles-numfmt` | `-` | opc_valid=True, xml_parts=6, soffice_pdf=974.2ms | PASS |
| `XLSX-05` | `XLSX` | `layout-mergecells` | `-` | opc_valid=True, xml_parts=6, soffice_pdf=981.1ms | PASS |
| `XLSX-06` | `XLSX` | `scale-1000rows` | `-` | opc_valid=True, xml_parts=6, soffice_pdf=1004.4ms | PASS |
| `PPTX-01` | `PPTX` | `geometry-16x9` | `-` | opc_valid=True, xml_parts=11, soffice_pdf=1100.0ms | PASS |
| `PPTX-02` | `PPTX` | `structure-multislide` | `-` | opc_valid=True, xml_parts=15, soffice_pdf=1133.4ms | PASS |
| `PPTX-03` | `PPTX` | `notes-hygiene` | `-` | opc_valid=True, xml_parts=13, soffice_pdf=1066.8ms | PASS |
| `PPTX-04` | `PPTX` | `graphics-shapes-table` | `-` | opc_valid=True, xml_parts=11, soffice_pdf=1115.4ms | PASS |
| `PPTX-05` | `PPTX` | `i18n-cjk-slides` | `-` | opc_valid=True, xml_parts=11, soffice_pdf=1105.0ms | PASS |
