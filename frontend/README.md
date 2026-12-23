# CYBERNEX Atlas

A local dashboard for the CYBERNEX FastAPI backend at revision 7d79dc7. It uses Node 22 or 24, standard browser modules and bundled offline data. There is no npm install, cloud account, API key or database migration.

## Run on Windows

Keep the existing backend running on port 8001. To start it if stopped, open one PowerShell terminal and run the following commands.

~~~powershell
Set-Location E:\CYBERNEX\backend
powershell.exe -NoProfile -ExecutionPolicy RemoteSigned -File .\start-dev.ps1
~~~

In a second terminal, start the local dashboard.

~~~powershell
Set-Location E:\CYBERNEX
node .\frontend\server.mjs
~~~

Open [the dashboard](http://127.0.0.1:5173/) using the exact numeric address and sign in with your existing CYBERNEX account. The server accepts only this host. It forwards API calls to the local backend on port 8001. Keep both services on loopback. This setup is for local development. Stop the frontend with Ctrl+C.

## Configure an endpoint

1. Choose **Assets → Edit site & IP** on the correct device, or select **Set location** on Overview. Search for the actual city and click the matching suggestion. Check the state or region and country. For example, both Bangalore and Bengaluru find Bengaluru, Karnataka, India.
2. Under **IP address source**, keep the registered address or select the correct Wi-Fi or Ethernet address. The adapter list is available only to admins and only when the Node host name matches the asset. Check that the console really is on the asset, especially on machines with virtual adapters. If the registered address is missing, the default can use a single eligible local IPv4 address. Where multiple addresses are available, choose an adapter or **Enter manually**. You can use `Get-NetIPConfiguration` on the endpoint to check which address belongs to the active adapter.
3. Choose **Save endpoint**, return to Overview and click the pin. The city marker represents the chosen city center. It does not track the device. Selecting a single-address adapter follows address changes on refresh. Manual entries are static. Use **Remove pin** and save to remove the site, or **Clear settings** to remove the address preference and site together.
4. The browser stores these annotations locally by user ID, asset ID and hostname. They do not update FastAPI or MySQL. They persist after sign-out. Anyone with access to this browser profile could read them. Use a separate profile on shared machines. Clearing this site's browser data removes the annotations and theme preference.

## Investigate activity

- **Map** supports dragging, double-click zoom, zoom buttons, Ctrl+wheel, arrow keys, plus and minus. Use the target control to recenter. Expand for a larger view and press Escape to return. City lights and borders are reference graphics. Only assigned sites create asset pins. Use the endpoint selector when more than one asset is at the same site.
- **Topology** shows collectors associated with the selected endpoint. Click a collector to see its record. The graph represents registration relationships. It does not infer network connections or attacks.
- **Network** summarizes source addresses found in the most recent 100 event records. Click an IP to see its scope, estimated country when available, matching endpoints and up to five matching event links. IPv4 and equivalent IPv4-mapped IPv6 records are grouped. The top search field also handles a single IPv4 or IPv6 address. Searches and map tiles require no external requests.
- **Events** shows the source address recorded by the event when available. The monitored endpoint's own address is a separate field in Details. A missing source remains **Not recorded**. Local service logons often lack a remote IP. No sample events or artificial alerts are inserted.
- **Overview** displays current coverage and outstanding alerts alongside event totals for the selected period. Choose a chart series, hover a bar or focus the chart and use arrow keys. Click a top event or **View endpoint events** to filter the explorer. Those explorer filters apply across stored history. Times use the browser time zone. Daily buckets follow UTC boundaries.
- **Overview**, **Analytics** and **Analysts** refresh every 30 seconds while visible unless paused or inspecting a chart, panel or expanded map. Refresh the other pages manually. Map and topology use the first 100 assets and 100 collectors. List pages show 25 rows. Coverage is based on the returned collector statuses. A stale collector remains stale until the backend receives an update.
- **Alerts** preserves role-based actions, history and supporting evidence. Saving an alert action changes the backend. Only the first 100 history records are displayed. After a conflict or timeout, reopen the details and check history before retrying. Missing timing samples have no average. Only admins see **Analysts**.

## Privacy and verification

Bearer tokens are held in browser memory. Reloading or signing out removes the session from the page. Issued tokens can remain valid on the server until they expire. The Node helpers check the current user through `GET /api/v1/auth/me`. Admins may read this host's non-loopback adapter names, IP addresses and address families. Search inputs and city names stay on the local machine. No address is sent to an external lookup service. Opening the optional data credit link visits the credited website.

Public IP lookups use a June 2026 snapshot and return only an approximate country when available. Routing, VPNs, mobile networks and hosting can make this estimate misleading. Private, shared, reserved and loopback addresses do not receive a country estimate. Neither pins nor IP countries establish a person's location.

Run the offline helper tests from the repository root.

~~~powershell
node --test .\frontend\network.test.mjs
~~~

Compare Overview with the analytics endpoints in Swagger over the same time period. Confirm that the selected device matches your asset and check one known event using **Raw record**. The dashboard will not start or stop the collector or detection worker.

## Upgrade and rollback

The supplied install.py is run from the extracted package outside the existing frontend. It checks the package, stages the change, moves your previous frontend into a unique backup folder in E:\CYBERNEX_BACKUPS and prints its full path. It protects modified dashboard files and keeps unrelated regular files. No Git operations are performed.

To roll back, stop Node and move the new frontend folder to a **different unused folder** outside the repository. Move the specific original backup folder printed by the installer back to E:\CYBERNEX\frontend, then start the original server. The backend and MySQL do not need to be restored.

## Data and graphics credits

- [IP Geolocation by DB-IP](https://db-ip.com/) • [IP to Country Lite](https://db-ip.com/db/download/ip-to-country-lite), June 2026, distributed through @ip-location-db/dbip-country. IPv4 and IPv6 ranges were converted to compressed, sorted binary records for local lookup. [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). See licenses/DBIP-LICENSE.
- [GeoNames](https://www.geonames.org/) via [cities.json](https://github.com/lutangar/cities.json), [CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). Place records were reduced to city, region, country code and rounded coordinates. The city-light overlay is a stylized rendering of settlement locations. See licenses/cities.json.txt.
- [Natural Earth](https://www.naturalearthdata.com/) public-domain shaded relief and [world-atlas](https://github.com/topojson/world-atlas) boundaries, recolored and combined with the city overlay in terrain.webp. See licenses/world-atlas.txt.
- [ipaddr.js](https://github.com/whitequark/ipaddr.js) and [Lucide](https://lucide.dev/) icon paths. License notices are included under licenses. Inter and Space Grotesk font licenses are alongside the server.
