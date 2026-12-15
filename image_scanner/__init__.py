"""Image Scanner: OCR-to-host intelligence.

The module turns an uploaded screenshot into validated host targets, then
hands selected targets to the existing Host Scanner and Subdomain Discovery.
It never guesses a hostname: every target carries the OCR line and confidence
that produced it.
"""
