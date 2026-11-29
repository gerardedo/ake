.PHONY: all clean

TECTONIC ?= tectonic
TECTONIC_VERSION = Tectonic 0.17.0

# The PDF records its build time unless this is set. A fixed value makes two
# builds of the same sources byte-identical, so SHA256SUMS can pin the PDF.
export SOURCE_DATE_EPOCH = 1795910400

all: ake.pdf

ake.pdf: Makefile ake.tex definitions.tex theorems.tex proofs.tex record.tex rekey.tex \
		driverlink.tex statement.tex composition.tex references.bib
	@version="$$($(TECTONIC) --version)"; \
		test "$$version" = "$(TECTONIC_VERSION)" || { \
			echo "need $(TECTONIC_VERSION), found $$version" >&2; exit 1; \
		}
	$(TECTONIC) --keep-logs --keep-intermediates ake.tex

clean:
	rm -f ake.pdf ake.aux ake.bbl ake.blg ake.log ake.out ake.toc
