"""Recent confirmed breach disclosures for the dashboard globe.

The source is a disclosure register, not a telemetry sensor. Jurisdiction is
used only at country level; it does not identify where an attacker operated.
"""

from datetime import date, datetime, timezone
from html.parser import HTMLParser
from urllib.parse import urljoin
from urllib.request import Request, urlopen

SOURCE = "https://breachcensus.com/recent"

# Approximate country centroids. The marker represents a country, not an exact
# organization or incident location. Unknown jurisdictions are omitted.
COUNTRIES = {
    "US": (39.8, -98.6, "United States"), "GB": (54.0, -2.5, "United Kingdom"),
    "UK": (54.0, -2.5, "United Kingdom"), "CA": (56.1, -106.3, "Canada"),
    "DE": (51.2, 10.5, "Germany"), "FR": (46.6, 2.2, "France"),
    "NL": (52.1, 5.3, "Netherlands"), "IE": (53.1, -8.0, "Ireland"),
    "ES": (40.5, -3.7, "Spain"), "IT": (42.8, 12.6, "Italy"),
    "AU": (-25.3, 133.8, "Australia"), "NZ": (-41.3, 174.8, "New Zealand"),
    "IN": (22.7, 79.0, "India"), "JP": (36.2, 138.3, "Japan"),
    "SG": (1.35, 103.8, "Singapore"), "BR": (-14.2, -51.9, "Brazil"),
    "ZA": (-30.6, 22.9, "South Africa"), "SE": (62.0, 15.0, "Sweden"),
    "NO": (61.0, 8.5, "Norway"), "BE": (50.5, 4.5, "Belgium"),
    "CH": (46.8, 8.2, "Switzerland"), "PL": (52.1, 19.2, "Poland"),
    "DK": (56.0, 9.5, "Denmark"), "FI": (64.0, 26.0, "Finland"),
    "AT": (47.5, 14.5, "Austria"), "PT": (39.4, -8.2, "Portugal"),
    "MX": (23.6, -102.5, "Mexico"), "KR": (36.4, 127.9, "South Korea"),
    "IL": (31.0, 35.0, "Israel"), "AE": (23.4, 53.8, "United Arab Emirates"),
}


class RecentTable(HTMLParser):
    def __init__(self):
        super().__init__()
        self.in_table = self.in_row = self.in_cell = False
        self.cells = []
        self.rows = []
        self.link = None

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "table" and not self.in_table:
            self.in_table = True
        elif self.in_table and tag == "tr":
            self.in_row, self.cells, self.link = True, [], None
        elif self.in_row and tag in ("td", "th"):
            self.in_cell = True
            self.cells.append("")
        elif self.in_cell and tag == "a" and not self.link:
            href = attrs.get("href", "")
            if href.startswith("/org/"):
                self.link = urljoin(SOURCE, href)

    def handle_data(self, data):
        if self.in_cell and self.cells:
            self.cells[-1] += data

    def handle_endtag(self, tag):
        if tag in ("td", "th"):
            self.in_cell = False
        elif tag == "tr" and self.in_row:
            self.in_row = False
            if len(self.cells) >= 5 and self.link:
                self.rows.append(([s.strip() for s in self.cells], self.link))
        elif tag == "table" and self.in_table:
            self.in_table = False


def parse_recent(html, limit=100):
    parser = RecentTable()
    parser.feed(html)
    events = []
    today = datetime.now(timezone.utc).date()
    for cells, link in parser.rows:
        name, affected, reported, jurisdiction, source = cells[:5]
        code = jurisdiction.split("-", 1)[0].upper()
        if code not in COUNTRIES or not name or not reported:
            continue
        try:
            day = datetime.strptime(reported, "%B %d, %Y").date()
        except ValueError:
            continue
        if day > today or (today - day).days > 90:
            continue
        lat, lon, country = COUNTRIES[code]
        events.append({
            "title": name, "country": country, "jurisdiction": jurisdiction,
            "lat": lat, "lon": lon, "reported": day.isoformat(),
            "affected": affected if affected != "—" else "Not listed",
            "source_type": source, "url": link,
            "location_basis": "Filing jurisdiction", "source_name": "BreachCensus", "category": "Data breach disclosure",
        })
        if len(events) >= limit:
            break
    return events


def fetch_recent(timeout=8):
    request = Request(SOURCE, headers={"User-Agent": "TALOS/0.1 (academic dashboard)"})
    with urlopen(request, timeout=timeout) as response:
        content = response.read(1_000_000).decode("utf-8", errors="replace")
    return parse_recent(content)

# Public, independently curated worldwide disclosure index. The Confirmed
# status signifies confirmation by the organization or regulator per method.
GLOBAL_SOURCE = "https://iccso.org.uk/incident-tracker/global"
GLOBAL_METHOD = "https://iccso.org.uk/incident-tracker/methodology"
COUNTRIES.update({
    "AR":(-34,-64,"Argentina"),"CL":(-30,-71,"Chile"),"CO":(4,-73,"Colombia"),
    "PE":(-10,-76,"Peru"),"UY":(-33,-56,"Uruguay"),"CN":(35,104,"China"),
    "HK":(22.3,114.2,"Hong Kong SAR China"),"TW":(23.7,121,"Taiwan"),
    "ID":(-2,118,"Indonesia"),"VN":(16,108,"Vietnam"),"TH":(15,101,"Thailand"),
    "PH":(13,122,"Philippines"),"MY":(4,102,"Malaysia"),"PK":(30,70,"Pakistan"),
    "BD":(24,90,"Bangladesh"),"NP":(28,84,"Nepal"),"LK":(7,81,"Sri Lanka"),
    "SA":(24,45,"Saudi Arabia"),"QA":(25.3,51.2,"Qatar"),"OM":(21,57,"Oman"),
    "KW":(29.3,47.7,"Kuwait"),"BH":(26,50.5,"Bahrain"),"TR":(39,35,"Türkiye"),
    "IR":(32,53,"Iran"),"IQ":(33,44,"Iraq"),"JO":(31,36,"Jordan"),
    "EG":(27,30,"Egypt"),"MA":(32,-6,"Morocco"),"NG":(10,8,"Nigeria"),
    "KE":(0,38,"Kenya"),"GH":(8,-1,"Ghana"),"GA":(-1,12,"Gabon"),
    "TZ":(-6,35,"Tanzania"),"ET":(9,40,"Ethiopia"),"UA":(49,32,"Ukraine"),
    "RU":(61,100,"Russia"),"CZ":(49.8,15.5,"Czechia"),"GR":(39,22,"Greece"),
    "RO":(46,25,"Romania"),"MD":(47,28,"Moldova"),"LT":(55,24,"Lithuania"),
    "LV":(57,25,"Latvia"),"EE":(59,25,"Estonia"),"IS":(65,-19,"Iceland"),
    "LU":(49.6,6.1,"Luxembourg"),"SI":(46,15,"Slovenia"),"SK":(49,19,"Slovakia"),
    "HU":(47,19,"Hungary"),"HR":(45,16,"Croatia"),"KZ":(48,68,"Kazakhstan"),
    "AD":(42.5,1.5,"Andorra"),"KY":(19.5,-80.5,"Cayman Islands"),
    "PR":(18.2,-66.5,"Puerto Rico"),
})

class GlobalTable(RecentTable):
    """The public global table has explicit date, organization, country, type and status."""
    def handle_starttag(self, tag, attrs):
        super().handle_starttag(tag,attrs)
        if self.in_cell and tag=="a" and not self.link:
            from urllib.parse import urlparse
            url=urljoin(GLOBAL_SOURCE,dict(attrs).get("href",""))
            parsed=urlparse(url)
            if parsed.scheme=="https" and parsed.netloc=="iccso.org.uk" and parsed.path.startswith("/incident-tracker/") and len(parsed.path)>len("/incident-tracker/"):
                self.link=url

def parse_global(html, limit=100, now=None):
    parser=GlobalTable()
    parser.feed(html)
    today=now or datetime.now(timezone.utc).date()
    country_by_name={v[2].casefold():v for v in COUNTRIES.values()}
    country_by_name.update({"turkey":COUNTRIES["TR"],"czech republic":COUNTRIES["CZ"]})
    results=[]
    for cells,link in parser.rows:
        if len(cells)<7:continue
        reported,name,country,sector,category,status,severity=cells[:7]
        if status.casefold()!="confirmed" or not name or country.casefold() not in country_by_name:continue
        try: day=date.fromisoformat(reported)
        except ValueError:continue
        if not 0<=(today-day).days<=90:continue
        lat,lon,country_name=country_by_name[country.casefold()]
        results.append(dict(title=name,country=country_name,jurisdiction=country_name,lat=lat,lon=lon,
                        reported=day.isoformat(),affected="Not listed in index",category=category,
                        sector=sector,source_type="Confirmed by organization or regulator (tracker)",
                        location_basis="Reported affected organization country",source_name="ICCSO Global Cyber Incident Tracker",
                        url=link))
    unique={r["url"]:r for r in results}
    return list(unique.values())[:limit]

def incident_record_text(event):
    """Normalize table facts, clearly labelled as extracted fields, not a verbatim article."""
    return ("Public disclosure index: "+event["title"]+". "
            + "Disclosed: "+event["reported"]+". "
            + event.get("location_basis","Filing jurisdiction")+": "+event["country"]+". "
            + "Incident category: "+event.get("category","Data breach disclosure")+". "
            + "Source status: "+event["source_type"]+". "
            + "Sector: "+event.get("sector","Not supplied")+". "
            + "See linked disclosure record for supporting sources and details.")

GLOBAL_CSV="https://iccso.org.uk/incident-tracker/data.csv"
COUNTRIES.update({"BG":(42.7,25.5,"Bulgaria"),"RS":(44,21,"Serbia"),
                  "MT":(35.9,14.4,"Malta"),"CY":(35,33,"Cyprus")})

def parse_global_csv(raw,limit=100,now=None):
    """Parse ICCSO's published CC BY 4.0 CSV with documented status and country fields."""
    import csv,io
    from urllib.parse import urlparse
    text=raw.decode("utf-8-sig") if isinstance(raw,bytes) else raw
    # Dataset begins with an attribution comment (not a CSV header).
    reader=csv.DictReader(io.StringIO("\n".join(s for s in text.splitlines() if not s.startswith("#"))))
    required={"date","organisation","country","sector","attack type","status","source URL"}
    if not required.issubset(set(reader.fieldnames or [])):raise ValueError("Global incident source schema changed.")
    names={v[2].casefold():v for v in COUNTRIES.values()}
    names.update({"turkey":COUNTRIES["TR"],"czech republic":COUNTRIES["CZ"]})
    today=now or datetime.now(timezone.utc).date()
    events=[]
    for row in reader:
        if (row.get("status") or "").strip().lower()!="confirmed":continue
        name=(row.get("organisation") or "").strip()
        country=(row.get("country") or "").strip()
        url=(row.get("source URL") or "").strip()
        try:
            day=date.fromisoformat(row["date"])
            parsed=urlparse(url)
            valid_url=parsed.scheme=="https" and parsed.hostname and not parsed.username and not parsed.password
        except (ValueError,TypeError):continue
        if not name or not valid_url or country.casefold() not in names or not 0<=(today-day).days<=90:continue
        lat,lon,country_name=names[country.casefold()]
        events.append(dict(title=name,country=country_name,jurisdiction=country_name,lat=lat,lon=lon,
                           reported=day.isoformat(),affected="Not listed in index",category=(row.get("attack type") or "Not specified"),
                           sector=(row.get("sector") or "Not supplied"),source_type="Confirmed by organization or regulator (tracker)",
                           location_basis="Reported affected organization country",source_name="ICCSO Global Cyber Incident Tracker",
                           url=url,license="CC BY 4.0",dataset_url=GLOBAL_CSV))
    groups={}
    seen=set()
    for event in sorted(events,key=lambda e:e["reported"],reverse=True):
        key=(event["title"].casefold(),event["country"],event["reported"])
        if key in seen:continue
        seen.add(key);groups.setdefault(event["country"],[]).append(event)
    result=[]
    # First include the most recent entry from each represented country;
    # then include additional recent entries. Do not reinterpret or invent geography.
    for n in range(max(map(len,groups.values()),default=0)):
        for rows in groups.values():
            if n<len(rows):result.append(rows[n])
            if len(result)>=limit:return result
    return result
