# Builds the hackathon report with plain `make`. acmart.cls and ACM-Reference-Format.bst are the ACM template files it needs.
#   make        builds report.pdf
#   make clean  removes the report's build files
all: report

report:
	latexmk -pdf -bibtex report.tex

clean:
	latexmk -C report.tex

.PHONY: all report clean
