"""Brands that scammers commonly impersonate, and the domains they really use.

Keys are lowercase words that may appear in a message or a domain. Values are the
registrable domains the brand actually owns. A link that mentions the brand but goes
somewhere else is a strong impersonation signal.

This list is deliberately small and easy to extend with a pull request.
"""

BRANDS: dict[str, dict] = {
    # Parcels and post
    "auspost": {"name": "Australia Post", "domains": ["auspost.com.au"], "aliases": ["australia post", "aus post"]},
    "usps": {"name": "USPS", "domains": ["usps.com"], "aliases": []},
    "ups": {"name": "UPS", "domains": ["ups.com"], "aliases": []},
    "fedex": {"name": "FedEx", "domains": ["fedex.com"], "aliases": []},
    "dhl": {"name": "DHL", "domains": ["dhl.com", "dhl.com.au", "dhl.de", "dhl.co.uk"], "aliases": []},
    "royalmail": {"name": "Royal Mail", "domains": ["royalmail.com"], "aliases": ["royal mail"]},
    "evri": {"name": "Evri", "domains": ["evri.com"], "aliases": []},
    "canadapost": {"name": "Canada Post", "domains": ["canadapost-postescanada.ca", "canadapost.ca"], "aliases": ["canada post"]},
    "nzpost": {"name": "NZ Post", "domains": ["nzpost.co.nz"], "aliases": ["nz post"]},
    "startrack": {"name": "StarTrack", "domains": ["startrack.com.au"], "aliases": []},
    # Tolls
    "linkt": {"name": "Linkt", "domains": ["linkt.com.au"], "aliases": []},
    "ezpass": {"name": "E-ZPass", "domains": ["e-zpassny.com", "ezpassnj.com", "e-zpassiag.com"], "aliases": ["e-zpass"]},
    "fastrak": {"name": "FasTrak", "domains": ["bayareafastrak.org"], "aliases": []},
    "sunpass": {"name": "SunPass", "domains": ["sunpass.com"], "aliases": []},
    # Government
    "mygov": {"name": "myGov", "domains": ["my.gov.au", "servicesaustralia.gov.au"], "aliases": []},
    "ato": {"name": "Australian Taxation Office", "domains": ["ato.gov.au"], "aliases": ["australian taxation office", "tax office"]},
    "medicare": {"name": "Medicare", "domains": ["servicesaustralia.gov.au", "my.gov.au", "medicare.gov"], "aliases": []},
    "centrelink": {"name": "Centrelink", "domains": ["servicesaustralia.gov.au", "my.gov.au"], "aliases": []},
    "irs": {"name": "IRS", "domains": ["irs.gov"], "aliases": ["internal revenue service"]},
    "hmrc": {"name": "HMRC", "domains": ["gov.uk"], "aliases": []},
    "dvla": {"name": "DVLA", "domains": ["gov.uk"], "aliases": []},
    "cra": {"name": "Canada Revenue Agency", "domains": ["canada.ca"], "aliases": ["canada revenue agency"]},
    "ird": {"name": "Inland Revenue (NZ)", "domains": ["ird.govt.nz"], "aliases": ["inland revenue"]},
    # Banks
    "commbank": {"name": "CommBank", "domains": ["commbank.com.au"], "aliases": ["commonwealth bank", "netbank"]},
    "nab": {"name": "NAB", "domains": ["nab.com.au"], "aliases": ["national australia bank"]},
    "anz": {"name": "ANZ", "domains": ["anz.com.au", "anz.com", "anz.co.nz"], "aliases": []},
    "westpac": {"name": "Westpac", "domains": ["westpac.com.au", "westpac.co.nz"], "aliases": []},
    "chase": {"name": "Chase", "domains": ["chase.com"], "aliases": []},
    "bankofamerica": {"name": "Bank of America", "domains": ["bankofamerica.com"], "aliases": ["bank of america"]},
    "wellsfargo": {"name": "Wells Fargo", "domains": ["wellsfargo.com"], "aliases": ["wells fargo"]},
    "barclays": {"name": "Barclays", "domains": ["barclays.co.uk", "barclays.com"], "aliases": []},
    "hsbc": {"name": "HSBC", "domains": ["hsbc.com", "hsbc.co.uk", "hsbc.com.au"], "aliases": []},
    # Payments, shopping, tech
    "paypal": {"name": "PayPal", "domains": ["paypal.com", "paypal.me"], "aliases": []},
    "amazon": {"name": "Amazon", "domains": ["amazon.com", "amazon.com.au", "amazon.co.uk", "amazon.ca", "amazon.de"], "aliases": []},
    "ebay": {"name": "eBay", "domains": ["ebay.com", "ebay.com.au", "ebay.co.uk"], "aliases": []},
    "apple": {"name": "Apple", "domains": ["apple.com", "icloud.com"], "aliases": ["icloud", "apple id"]},
    "microsoft": {"name": "Microsoft", "domains": ["microsoft.com", "live.com", "outlook.com", "office.com"], "aliases": ["outlook", "office 365"]},
    "google": {"name": "Google", "domains": ["google.com", "gmail.com", "youtube.com"], "aliases": []},
    "netflix": {"name": "Netflix", "domains": ["netflix.com"], "aliases": []},
    "facebook": {"name": "Facebook", "domains": ["facebook.com", "fb.com", "meta.com"], "aliases": ["meta"]},
    "instagram": {"name": "Instagram", "domains": ["instagram.com"], "aliases": []},
    "whatsapp": {"name": "WhatsApp", "domains": ["whatsapp.com"], "aliases": []},
    "telstra": {"name": "Telstra", "domains": ["telstra.com.au", "telstra.com"], "aliases": []},
    "optus": {"name": "Optus", "domains": ["optus.com.au"], "aliases": []},
    "coinbase": {"name": "Coinbase", "domains": ["coinbase.com"], "aliases": []},
    "binance": {"name": "Binance", "domains": ["binance.com"], "aliases": []},
    "norton": {"name": "Norton", "domains": ["norton.com"], "aliases": []},
    "mcafee": {"name": "McAfee", "domains": ["mcafee.com"], "aliases": []},
    "geeksquad": {"name": "Geek Squad", "domains": ["bestbuy.com"], "aliases": ["geek squad"]},
}

# Words that appear inside many brand names and would cause false matches on their own.
SHORT_BRANDS_NEED_EXACT = {"ups", "nab", "anz", "ato", "irs", "ird", "cra", "dhl"}


def all_official_domains() -> set[str]:
    out: set[str] = set()
    for b in BRANDS.values():
        out.update(b["domains"])
    return out
