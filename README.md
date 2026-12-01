# URL Analyzer

An explainable, browser-based URL risk analyzer built with JavaScript.

## Features

- URL normalization and syntax validation
- HTTP/HTTPS and unusual-port checks
- IP, private-network, and local-host detection
- Punycode and mixed-script indicators
- Heuristic brand impersonation and typo-squatting checks
- Known URL-shortener detection
- Redirect parameter inspection
- Suspicious keyword and path analysis
- Executable and archive extension checks
- Explainable checks and grouped risk scoring

## Important security note

This project uses local heuristic rules. It does not query live phishing feeds, inspect the destination website, verify domain age, or guarantee that a URL is safe. A low-risk result means only that this analyzer did not find strong warning signs in the URL itself.

The project makes no external API requests, so it has no API quota or daily API usage limit. It also cannot provide live threat-intelligence coverage without a separately configured backend or threat-intelligence service.



# LINK
! = "   https://mediproten.github.io/UrlChecker   "
