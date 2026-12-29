#!/usr/bin/env python3
"""Generates shared/knowledge.json — the single rule base consumed by BOTH the
in-browser TypeScript engine and the Python backend engine.

Regexes are authored as raw strings here (no JSON backslash escaping pain) and
kept to the common JS/Python subset: no named groups, fixed-width lookbehinds only.
All patterns are matched case-insensitively and ASCII-only (re.ASCII in Python).
"""
import json, pathlib

# ----------------------------------------------------------------------------
# Scam pattern rules.  weight = points added (once per rule).
# group = column in the explainable risk breakdown.
# cat   = category the rule votes for (None = no vote).
# ----------------------------------------------------------------------------
RULES = [
 dict(id="ELECTRICITY_DISCONNECTION", label="Electricity disconnection threat", group="Pressure & Threat", cat="electricity", weight=24,
      why="Threatens power cut over an 'unpaid bill' — a hallmark of electricity-department impersonation scams.",
      patterns=[
        r"\b(?:electricity|electric|power|bijli|msedcl|mseb|discom|meter|supply)\b[^\n]{0,100}\b(?:disconnect(?:ed|ion)?|cut|cut[- ]off|terminated?|suspended|discontinu(?:ed|ation)|switch(?:ed)? off|snapped)\b",
        r"\b(?:disconnect(?:ed|ion)?|cut|terminat\w+|discontinu\w+)\b[^.\n]{0,60}\b(?:electricity|power|supply|connection)\b",
        r"\bunpaid\b[^.\n]{0,30}\b(?:electricity|power)\b[^.\n]{0,20}\bbill\b"]),
 dict(id="APK_FILE", label="APK / sideloaded app file", group="Malicious Delivery", cat="apk_malware", weight=34, neutralize=True,
      why="Directs the victim to install an Android package (.apk) outside the Play Store — the standard malware/spyware vector.",
      patterns=[r"[\w-]+\.apk\b", r"\bapk\b"]),
 dict(id="APP_INSTALL_PROMPT", label="App download / install instruction", group="Malicious Delivery", cat="apk_malware", weight=10, neutralize=True,
      why="Instructs the recipient to download or install software from a message.",
      patterns=[r"\b(?:download|install)\b[^.\n]{0,40}\b(?:app|application|software)\b"]),
 dict(id="LOTTERY_PRIZE", label="Lottery / prize claim", group="Lure & Reward", cat="lottery", weight=24,
      why="Claims an unsolicited prize or lucky-draw win — advance-fee lure.",
      patterns=[
        r"\b(?:lottery|lucky draw|jackpot|kbc|kaun banega crorepati)\b",
        r"\b(?:you(?:'ve| have)? (?:been selected|won)|you are (?:a |the )?winner)\b",
        r"\bprize\b[^.\n]{0,40}\b(?:claim|money|amount|worth|lakh|crore)\b",
        r"\b(?:lakh|crore)s?\b[^.\n]{0,30}\b(?:won|prize|lottery|reward)\b",
        r"\bclaim (?:your|the) (?:prize|reward|gift|winning)\w*",
        r"\bwin\b[^.\n]{0,15}(?:₹|\brs\.?|\binr\b)\s?[\d,.]+"]),
 dict(id="INVESTMENT_RETURNS", label="Unrealistic investment returns", group="Lure & Reward", cat="investment", weight=24,
      why="Promises guaranteed / outsized returns or pushes a 'VIP' trading group — classic investment fraud.",
      patterns=[
        r"\b(?:guaranteed|assured|fixed)\s+(?:daily |weekly |monthly )?(?:returns?|profits?|income)\b",
        r"\b(?:double|triple)\s+(?:your\s+)?(?:money|investment)\b",
        r"\b\d{2,4}\s?%\s*(?:returns?|profits?|roi|growth)\b",
        r"\b(?:daily|weekly)\s+(?:profit|income|earning)s?\b",
        r"\b(?:crypto|bitcoin|forex|trading|stock)\b[^.\n]{0,50}\b(?:tips?|signals?|vip|group|profit)\b",
        r"\bvip\s+(?:group|channel|members?)\b",
        r"\bipo\s+allotment\b",
        r"\binvest\b[^.\n]{0,40}(?:₹|\brs\.?|\binr\b)\s?[\d,]+"]),
 dict(id="ACCOUNT_SUSPENSION", label="Account suspension / blocking threat", group="Pressure & Threat", cat="banking_kyc", weight=18,
      why="Threatens to block or suspend an account, card, wallet or SIM to force a rushed reaction.",
      patterns=[
        r"\b(?:account|a/c|card|wallet|sim|upi|number|netbanking|net banking)\b[^.\n]{0,50}\b(?:blocked|suspended|deactivated|frozen|freeze|closed|restricted|locked|disabled)\b",
        r"\b(?:blocked|suspended|deactivated|frozen)\b[^.\n]{0,30}\b(?:account|a/c|card|wallet|sim)\b",
        r"\b(?:account|page|profile|channel|number|connection|service)\b[^.\n]{0,60}\b(?:deleted|disabled|removed|banned|terminated|deactivated)\b",
        r"\b(?:violat\w+|copyright|community guidelines|policy)\b[^.\n]{0,60}\b(?:deleted|disabled|removed|banned|suspended|terminated)\b"]),
 dict(id="KYC_UPDATE", label="KYC / PAN / Aadhaar update request", group="Credential Theft", cat="banking_kyc", weight=20,
      why="Asks for KYC/PAN/Aadhaar 'updation' — a common pretext for harvesting identity and banking credentials.",
      patterns=[
        r"\bkyc\b",
        r"\b(?:pan|aadhaar|aadhar)\b[^.\n]{0,30}\b(?:update|link|verify|verification|expire\w*|mandatory)\b",
        r"\b(?:update|verify|complete)\b[^.\n]{0,25}\b(?:pan|aadhaar|aadhar|kyc)\b"]),
 dict(id="OTP_REQUEST", label="OTP / PIN / CVV request", group="Credential Theft", cat=None, weight=28,
      why="Asks the recipient to reveal a one-time password, PIN or CVV. No legitimate institution does this.",
      neutralize=True,
      patterns=[
        r"\b(?:share|send|tell|give|provide|forward|reply with|enter|read out|confirm)\b[^.\n]{0,40}\b(?:otp|one[- ]time password|pin|cvv|mpin|password|passcode|verification code)\b",
        r"\b(?:otp|cvv|mpin|upi pin|atm pin)\b[^.\n]{0,30}\b(?:share|send|tell|give|required|needed)\b"]),
 dict(id="UPI_PAYMENT_REQUEST", label="Payment / UPI transfer demand", group="Payment Demand", cat="upi_payment", weight=22,
      why="Demands an immediate payment or UPI transfer, often to an individual-style handle.",
      patterns=[
        r"\b(?:pay|send|transfer|deposit|remit|clear|settle|make payment)\b[^.\n]{0,60}(?:₹|\brs\.?|\binr\b|rupees?|\bamount\b|\bfee\b|\bcharges?\b|\bbill\b|\bdues?\b)",
        r"(?:₹|\brs\.?|\binr\b)\s?[\d,]+(?:\.\d+)?[^.\n]{0,40}\b(?:pay|send|transfer|deposit)\b",
        r"\bscan\b[^.\n]{0,20}\bqr\b",
        r"\b(?:collect|payment)\s+request\b",
        r"\bapprove\b[^.\n]{0,25}\b(?:request|payment|collect)\b",
        r"\b(?:accept|approve|confirm)\b[^.\n]{0,20}\b(?:collect|payment|money)\s+request\b",
        r"\b(?:send|transfer|pay)\b[^.\n]{0,25}\b(?:on|via|through|using|to)\s+(?:gpay|google pay|phonepe|paytm|bhim)\b",
        r"\b\d{3,6}\b[^.\n]{0,12}\b(?:bhej\w*|bhijwa\w*)\b",
        r"\b(?:bhej\w*|bhijwa\w*)\b[^.\n]{0,30}\b\d{3,6}\b",
        r"\bupi\b[^.\n]{0,40}\b(?:pay|transfer|send)\b",
        r"\b(?:pay|send|transfer)\b[^.\n]{0,40}\bupi\b",
        r"\b(?:pay|send|transfer|deposit|remit)\b[^.\n]{0,50}[a-z0-9._-]+@[a-z]{2,24}\b",
        r"\b(?:pay|send|transfer|deposit|remit)\b[^.\n]{0,30}\b(?:a/c|account|acct)\b"]),
 dict(id="ADVANCE_FEE", label="Advance / processing fee demand", group="Payment Demand", cat=None, weight=18,
      why="Asks for a fee before releasing a prize, parcel, loan or refund — advance-fee fraud.",
      patterns=[
        r"\b(?:processing|registration|clearance|customs|release|activation|handling|insurance|tax|gst|redelivery|re-delivery)\s+(?:fee|charge|charges|amount|deposit|duty)\b",
        r"\brefundable\s+(?:deposit|fee|amount)\b",
        r"\b(?:shipping|freight|transport|courier)\s+(?:fee|charge|charges|cost)\b",
        r"\bpay\b[^.\n]{0,10}\b(?:shipping|freight|customs)\b",
        r"\b(?:id|joining|uniform|kit|training|verification|membership|booking)\s+(?:fee|charge|charges|deposit)\b",
        r"\b(?:customs|clearance|processing|registration|release|activation|delivery|insurance|security)\b[^.\n]{0,20}(?:₹|\brs\.?|\binr\b)\s?[\d,]{3,}",
        r"\bpay\b[^.\n]{0,15}(?:₹|\brs\.?|\binr\b)\s?[\d,]+[^.\n]{0,25}\b(?:to (?:confirm|release|receive|unlock|activate|claim|get)|for (?:confirmation|release|registration|verification))\b",
        r"\bsecurity\s+deposit\b"]),
 dict(id="FAKE_SUPPORT", label="Fake support / call-back lure", group="Social Engineering", cat=None, weight=12,
      why="Pushes the victim to phone or WhatsApp a 'helpline' or 'officer' the attacker controls.",
      patterns=[
        r"\b(?:customer\s*(?:care|support|service)|helpline|toll[- ]?free|support team|care executive|call cent(?:re|er))\b",
        r"\b(?:call|contact|speak to|talk to|reach)\b[^.\n]{0,30}\b(?:officer|executive|manager|inspector|agent|desk|helpdesk|cancellation|billing)\b",
        r"\b(?:call|contact|whatsapp|dial)\b[^.\n]{0,30}(?:\+\s?91|\b[6-9]\d{4}[\s-]?\d{5}\b|\b1800\b|\b1[\s-]?8\d\d[\s-]?\d{3})"]),
 dict(id="URGENCY", label="Urgency / time pressure", group="Urgency", cat=None, weight=14,
      why="Manufactures time pressure so the victim acts before thinking.",
      patterns=[
        r"\b(?:urgent(?:ly)?|immediately|asap|right away|at once|final (?:notice|warning|reminder)|last (?:chance|warning|day)|act now|hurry|expires? (?:today|tonight|soon)|today only)\b",
        r"\bwithin\s+(?:the next\s+)?\d{1,2}\s*(?:hours?|hrs?|minutes?|mins?)\b",
        r"\b(?:pay|act|reply|respond|call|verify|update|complete|confirm|send)\b[^.\n]{0,25}\bin\s+(?:the next\s+)?\d{1,2}\s*(?:hours?|hrs?|minutes?|mins?)\b",
        r"\b(?:tonight|today)\b[^.\n]{0,25}\b\d{1,2}(?::\d{2})?\s*(?:am|pm)\b",
        r"\bby\s+\d{1,2}(?::\d{2})?\s*(?:am|pm)\b",
        r"\bwill be (?:disconnected|blocked|suspended|closed|deactivated|cut)\b[^.\n]{0,20}\b(?:today|tonight|tomorrow)\b",
        r"\b(?:right now|this minute|within the hour|before it(?:'s| is) too late|without delay)\b",
        r"\b(?:last|final)\s+(?:date|day)\b[^.\n]{0,20}\b(?:today|tomorrow)\b",
        r"\b(?:deleted|disabled|removed|banned|blocked|suspended|closed|deactivated|cancell?ed)\b[^.\n]{0,20}\b(?:in|within)\s+\d{1,3}\s*(?:hours?|hrs?|minutes?|mins?|days?)\b"]),
 dict(id="COURIER_CUSTOMS", label="Courier / customs hold", group="Lure & Reward", cat="courier", weight=20,
      why="Claims a parcel is held, undeliverable or in customs and asks for a small fee or details.",
      patterns=[
        r"\b(?:parcel|package|shipment|consignment|courier|delivery)\b[^.\n]{0,60}\b(?:held|hold|on hold|stuck|pending|failed|undelivered|returned|customs|incomplete address|unable to deliver)\b",
        r"\b(?:customs|redelivery|re-delivery|delivery)\s+(?:fee|charge|duty)s?\b",
        r"\b(?:gift|parcel|package|consignment)\b[^.\n]{0,40}\b(?:from abroad|from (?:uk|usa|london|dubai|canada)|waiting for you|is ready for delivery)\b",
        r"\b(?:update|confirm|verify|complete|correct)\b[^.\n]{0,20}\baddress\b[^.\n]{0,40}\b(?:deliver\w*|parcel|package|post)\b",
        r"\b(?:india post|speed post|dtdc|bluedart|blue dart|delhivery|fedex|dhl)\b[^.\n]{0,60}\b(?:fee|pay|failed|held|address)\b"]),
 dict(id="GOVT_LEGAL_THREAT", label="Legal / arrest threat", group="Pressure & Threat", cat="govt_impersonation", weight=30,
      why="Invokes police, arrest, FIR or a 'digital arrest' to intimidate — a known authority-impersonation scam.",
      patterns=[
        r"\b(?:arrest(?:ed)?|warrant|digital arrest|fir|case (?:has been )?(?:registered|filed)|money laundering|narcotics|legal action|court notice|summons|seized)\b",
        r"\b(?:cbi|ncb|enforcement directorate|cyber ?crime|income tax|customs department|trai)\b[^.\n]{0,60}\b(?:notice|case|complaint|investigation|violation)\b"]),
 dict(id="JOB_TASK", label="Task / work-from-home earning lure", group="Lure & Reward", cat="job_task", weight=22,
      why="Offers easy daily earnings for simple 'tasks' — a recruitment/task-scam lure that escalates to deposits.",
      patterns=[
        r"\b(?:part[- ]time|work from home|wfh)\b[^.\n]{0,40}\b(?:job|work|income|earn\w*)\b",
        r"\bearn\b[^.\n]{0,20}(?:₹|\brs\.?)\s?[\d,]+[^.\n]{0,20}\b(?:daily|per day|a day|weekly)\b",
        r"\b(?:like|subscribe|rate|review|follow)\b[^.\n]{0,30}\b(?:videos?|youtube|products?|hotels?|reels?|instagram|posts?|pages?)\b[^.\n]{0,30}\b(?:earn|task|commission|pay)\b",
        r"\btasks?\b[^.\n]{0,30}\b(?:commission|complete|earn|telegram)\b"]),
 dict(id="REFUND_CASHBACK", label="Refund / cashback lure", group="Lure & Reward", cat="refund", weight=14,
      why="Dangles a refund, reversal or cashback that requires clicking or sharing details.",
      patterns=[
        r"\b(?:refund|cashback|cash back|reversal|reimbursement)\b[^.\n]{0,60}\b(?:pending|processed|approved|credited|claim|click|link|failed|excess)\b",
        r"\b(?:excess|extra)\s+(?:amount|payment|charge)\b"]),
 dict(id="REMOTE_ACCESS", label="Remote-access tool request", group="Credential Theft", cat="remote_access", weight=30, neutralize=True,
      why="Asks the victim to install a screen-sharing/remote-control tool — gives the attacker device and banking-app control.",
      patterns=[r"\b(?:anydesk|teamviewer|quick ?support|ammyy|rustdesk|airdroid|screen[- ]?share)\b", r"\bremote\s+(?:access|support|control)\b"]),
 dict(id="CREDENTIAL_PROMPT", label="Verify / login credential prompt", group="Credential Theft", cat="phishing", weight=14,
      why="Prompts the recipient to 'verify' or 'confirm' account details or log in via a message.",
      patterns=[
        r"\b(?:login|log in|sign in|verify|confirm|validate)\b[^.\n]{0,30}\b(?:account|identity|details|credentials|password|card|netbanking|net banking|profile)\b",
        r"\bclick\b[^.\n]{0,25}\b(?:verify|confirm|update|login)\b",
        r"\b(?:appeal|restore|recover|unlock)\b[^.\n]{0,20}\b(?:here|now|below|link|account)\b"]),
 dict(id="SECRECY", label="Secrecy / isolation instruction", group="Social Engineering", cat=None, weight=10,
      why="Tells the victim not to talk to family, bank or police — isolation is a coercion tactic.",
      patterns=[
        r"\b(?:do not|don't|dont|never)\s+(?:tell|inform|discuss)\b[^.\n]{0,30}\b(?:anyone|anybody|family|others|bank|police)\b",
        r"\bkeep\b[^.\n]{0,15}\b(?:confidential|secret|private)\b"]),
 dict(id="CLICK_LINK", label="Click-the-link prompt", group="Malicious Delivery", cat=None, weight=8,
      why="Pushes the recipient to open a link from an unsolicited message.",
      patterns=[r"\b(?:click|tap|open|visit|follow)\b[^.\n]{0,30}\b(?:link|url|below|here|website|site)\b", r"\bclick here\b"]),
]

# ---- Broader coverage: scam FAMILIES rather than single wordings.  weight >= 30 only for phrases that are almost never genuine ----
NEW_RULES = [
 dict(id="JOB_EARNING_PROMISE", label="Easy daily earnings promise", group="Lure & Reward", cat="job_task", weight=30,
      why="Promises a fixed daily/weekly income for little effort or from home — the opening line of task, data-entry and recruitment scams.",
      patterns=[
        r"\bearn\w*\b[^.\n]{0,30}\d[^.\n]{0,25}\b(?:per|a|each|every|/)\s?(?:day|week|hour)\b",
        r"\bearn\w*\b[^.\n]{0,30}\d[^.\n]{0,25}\b(?:daily|weekly|hourly)\b",
        r"\b\d[\d,]*\s*(?:/|per|a)\s?(?:day|week)\b[^.\n]{0,40}\b(?:work|home|online|mobile|tasks?|earn\w*|income|payout)\b",
        r"\bwork(?:ing)?\s+from\s+home\b[^.\n]{0,60}\b(?:earn\w*|income|salary|commission|payout|rs\.?|\d{4,})",
        r"\b(?:earn\w*|income|salary)\b[^.\n]{0,50}\b(?:from|at)\s+home\b",
        r"\bghar\s+baithe\b[^.\n]{0,30}\b(?:kamao|kamaye|kamayen|kamai|earn\w*|paise)\b",
        r"\b(?:kamao|kamaye|kamayen|kamaiye)\b[^.\n]{0,30}\b(?:rozana|roz|rojana|daily|per day)\b",
        r"\bcomplete\s+\d*\s*tasks?\b[^.\n]{0,50}\b(?:commission|earn\w*|paid|money|reward|income)\b",
        r"\bonline\s+tasks?\s+(?:job|work)\b",
        r"\b(?:rs\.?|₹)\s?\d[\d,]*\s*(?:each|per\s+(?:like|task|video|review|reel|click|order|post))\b",
        r"\bdaily\s+withdraw\w*\b",
        r"\b(?:job|work|captain|driver|partner|delivery)\b[^.\n]{0,40}\bearn\w*\b[^.\n]{0,30}\d[^.\n]{0,15}\b(?:monthly|per month|a month)\b",
        r"\bearn\w*\b[^.\n]{0,30}\d[^.\n]{0,15}\b(?:monthly|per month)\b[^.\n]{0,40}\b(?:register|apply|join|bike|work)\b",
        r"\b(?:typing|data entry|form filling|copy[- ]?paste|ad posting)\b[^.\n]{0,25}\b(?:job|work|jobs)\b",
        r"\b(?:daily|weekly)\s+(?:payout|payment|salary|bonus)\b",
        r"\bwork(?:ing)?\s+from\s+home\b[^.\n]{0,40}\bsalary\b",
        r"\bsalary\b[^.\n]{0,40}\b(?:work from home|wfh)\b",
        r"\bno\s+(?:investment|deposit|fees?)\b[^.\n]{0,40}\b(?:job|work|earn\w*|income|payout)\b",
        r"\b(?:job|work|earn\w*|income|payout)\b[^.\n]{0,40}\bno\s+(?:investment|deposit|fees?)\b",
        r"\b(?:get|earn|receive)\b[^.\n]{0,15}\bcommission\b[^.\n]{0,20}\b(?:instantly|daily|per task|immediately)\b",
        r"घर\s?बैठे[^.\n।]{0,30}(?:कमाएं|कमाओ|कमाई|पैसे)", r"घरबसल्या[^.\n।]{0,30}(?:कमवा|कमाई|पैसे)"]),
 dict(id="PRIZE_CLAIM", label="Prize / free-gift claim", group="Lure & Reward", cat="lottery", weight=30,
      why="Says you have won money or a gift you never applied for, or offers a 'free' high-value item — a bait that leads to fees or data theft.",
      patterns=[
        r"\byou(?:'ve| have)?\s+won\b[^.\n]{0,40}(?:₹|\brs\.?|\binr\b|lakh|crore|\bcar\b|iphone|prize|reward|gift|lottery|voucher)",
        r"\b(?:lucky|grand)\s+(?:winner|customer|user|draw)\b",
        r"\bwin\b[^.\n]{0,25}\b(?:bike|car|iphone|laptop|scooter|gold|cash|prize|reward|smartphone|tv)\b",
        r"\bwinners?\s+(?:will be\s+)?(?:announced|declared)\b",
        r"\bfree\b[^.\n]{0,25}\b(?:recharge|iphone|smartphone|laptop|gift|data|gold|tv|scooter|netflix|prime|subscription|diamonds?|coins|vouchers?)\b",
        r"\bclaim\b[^.\n]{0,15}\b(?:reward|prize|gift|winning|bonus|voucher)\b",
        r"\b(?:you|your\s+(?:mobile\s+)?(?:number|sim|email|id))\s+(?:have\s+)?won\b",
        r"\bwon\b[^.\n]{0,15}(?:₹|\brs\.?|\binr\b)\s?[\d,]{6,}",
        r"\b(?:lottery|lucky draw|jackpot)\b[^.\n]{0,40}\b(?:won|winner|claim|reply|contact)\b",
        r"\bwon\b[^.\n]{0,25}\b(?:lottery|lucky draw|jackpot)\b",
        r"\bscratch\s*card\b[^.\n]{0,40}\b(?:won|win|reward|prize|car|cash)\b",
        r"\byou(?:'ve| have| are)?\s+(?:been\s+)?(?:selected|chosen|picked)\b[^.\n]{0,40}\b(?:free|gift|prize|reward|iphone|lucky|recharge|lifetime)\b"]),
 dict(id="INVEST_GUARANTEE", label="Guaranteed-profit / tips-group pitch", group="Lure & Reward", cat="investment", weight=30,
      why="Guaranteed profit, 'sure-shot' tips or doubling money does not exist in real investing — typical of fake trading groups and apps.",
      patterns=[
        r"\b(?:guaranteed|assured|fixed|sure|risk[- ]free)\s+(?:daily |weekly |monthly )?(?:returns?|profits?|income|gains?)\b",
        r"\b(?:double|triple|2x|3x|5x|10x)\s+(?:your\s+)?(?:money|investment|amount)\b",
        r"\bsure[- ]?shot\b",
        r"\b\d{2,3}\s?%\s*(?:accuracy|success rate|hit rate)\b",
        r"\b\d{1,3}\s?%\s*(?:returns?|profit|roi)\s*(?:daily|weekly|per (?:day|week)|every (?:day|week))\b",
        r"\b(?:intraday|options?|jackpot|premium)\s+(?:calls?|tips?)\b",
        r"\b(?:vip|premium|free)\s+(?:trading\s+)?(?:group|channel|tips?|calls?|signals?)\b",
        r"\bcrypto\b[^.\n]{0,30}\b(?:mining|airdrop|doubling)\b",
        r"\b(?:gold|forex|crypto|share|stock|currency|bitcoin)\s+trading\b[^.\n]{0,60}\b(?:invest\w*|returns?|profit|double)\b",
        r"\bdouble\b[^.\n]{0,20}\b(?:in|after|within)\s+\d+\s*(?:days?|weeks?|months?)\b",
        r"\breturns?\b[^.\n]{0,25}\bdouble\b",
        r"\b\d{2,4}\s?%\s*(?:returns?|profits?|roi|growth)\b",
        r"\b(?:ai|trading|crypto)\s+bot\b",
        r"\b(?:deposit|invest|buy)\b[^.\n]{0,15}\b(?:usdt|bitcoin|crypto)\b",
        r"\b\d{1,3}\s?%\s*(?:daily|weekly|monthly)\s*(?:returns?|profits?|roi|income|interest)\b",
        r"\b(?:usdt|bitcoin|crypto|trading)\b[^.\n]{0,40}\b(?:deposit|invest|withdraw\w*)\b[^.\n]{0,40}\b(?:today|daily|now|anytime|profit)\b",
        r"\b(?:withdraw|get back)\b[^.\n]{0,25}\b(?:double|2x|triple)\b"]),
 dict(id="LOAN_LURE", label="Instant / no-document loan offer", group="Lure & Reward", cat="loan_fraud", weight=20,
      why="Offers a loan with no documents or credit check — fake lenders then ask for a 'processing fee' or install a harassing loan app.",
      patterns=[
        r"\b(?:instant|quick|easy|pre[- ]?approved|urgent|personal)\s+loan\b",
        r"\bloan\b[^.\n]{0,50}\b(?:approved|sanctioned|disburs\w+|credited in|within \d+ (?:minutes?|mins?|hours?))\b",
        r"\b(?:no|without)\s+(?:cibil|credit (?:check|score)|documents?|collateral|income proof)\b"]),
 dict(id="BLACKMAIL_THREAT", label="Blackmail / exposure threat", group="Pressure & Threat", cat="sextortion_blackmail", weight=34,
      why="Threatens to leak private photos, videos or contacts unless you pay — extortion, which usually grows if you pay.",
      patterns=[
        r"\b(?:recorded|captured)\b[^.\n]{0,25}\b(?:your\s+)?(?:video call|nude|private|intimate|obscene)",
        r"\bmorphed\b",
        r"\b(?:will|shall)\s+(?:send|share|post|upload|leak|publish|circulate)\b[^.\n]{0,60}\b(?:to|with)\s+(?:all\s+)?your\s+(?:contacts|contact list|family|relatives|friends|colleagues|boss)\b",
        r"\b(?:pay|send)\b[^.\n]{0,40}\b(?:or|otherwise|else|failing which)\b[^.\n]{0,40}\b(?:viral|leak|expose|share|post)\b"]),
 dict(id="FAMILY_EMERGENCY", label="'New number' / family emergency story", group="Social Engineering", cat="family_emergency", weight=24,
      why="A 'relative or friend' on an unknown number with an urgent need is the standard impersonation opener; the real person is never asked first.",
      patterns=[
        r"\b(?:this is|it'?s|its)\s+my\s+new\s+(?:number|no\.?|phone number|mobile number)\b",
        r"\b(?:save|update)\s+(?:this|my new)\s+(?:number|no)\b",
        r"\b(?:ye|yeh|ya)\s+mera\s+naya\s+(?:number|no)\b", r"\bmera\s+naya\s+number\b",
        r"\b(?:lost|broke|broken|damaged|stolen|dropped)\s+(?:my\s+)?(?:old\s+)?(?:phone|mobile)\b",
        r"\bphone\b[^.\n]{0,15}\b(?:kharab|kho gaya|chori|toot|gum)\b",
        r"\b(?:met with|had)\s+an?\s+accident\b[^.\n]{0,60}\b(?:money|hospital|urgent|send|pay)\b",
        r"\bneed\s+money\b[^.\n]{0,40}\b(?:hospital|emergency|urgently|accident)\b",
        r"\b(?:don'?t|do not)\s+call\b[^.\n]{0,20}\b(?:message|text|msg|only)\b"]),
 dict(id="DIGITAL_ARREST", label="'Digital arrest' / fake officer script", group="Pressure & Threat", cat="govt_impersonation", weight=34,
      why="Fake police/CBI/customs 'officers' claim a parcel with drugs or a case in your name and keep you on a call — a known coercion script. Real agencies do not arrest or take money online.",
      patterns=[
        r"\bdigital\s+arrest\b",
        r"\b(?:stay|remain|keep)\b[^.\n]{0,15}\b(?:on|in)\s+(?:the\s+)?(?:video\s+)?call\b",
        r"\bdo\s+not\s+(?:disconnect|cut|end)\b[^.\n]{0,15}\bcall\b",
        r"\b(?:drugs?|narcotics|contraband|illegal items?|fake passports?)\b[^.\n]{0,60}\b(?:parcel|package|courier|aadhaar|seized|customs)\b",
        r"\b(?:parcel|package|courier|aadhaar|sim)\b[^.\n]{0,60}\b(?:drugs?|narcotics|contraband|money laundering|illegal activit\w+)\b",
        r"\b(?:cbi|ncb|enforcement directorate|cyber ?crime|narcotics|customs|police)\b[^.\n]{0,15}\b(?:officer|inspector|department|team)\b[^.\n]{0,60}\b(?:case|aadhaar|parcel|arrest|complaint)\b",
        r"\b(?:press|dial)\s+\d\b[^.\n]{0,25}\b(?:officer|executive|speak|talk)\b"]),
 dict(id="UPI_PIN_TO_RECEIVE", label="Asks for UPI PIN / QR scan to 'receive' money", group="Credential Theft", cat="marketplace_qr", weight=34, neutralize=True,
      why="Receiving money never needs your UPI PIN or a QR scan. Doing so sends money out of your account.",
      patterns=[
        r"\b(?:enter|share|type|put|send)\b[^.\n]{0,30}\bupi\s*pin\b",
        r"\bupi\s*pin\b[^.\n]{0,40}\b(?:receive|get|credit)\b",
        r"\bscan\b[^.\n]{0,30}\bqr\b[^.\n]{0,50}\b(?:receive|get|credit)\b",
        r"\breceive\b[^.\n]{0,20}\bmoney\b[^.\n]{0,40}\b(?:scan|pin|qr)\b",
        r"\bscan\b[^.\n]{0,25}\b(?:pin|password)\b",
        r"\bpin\b[^.\n]{0,15}\b(?:daal|dal|dalo|enter|dalna)\b",
        r"\bqr\b[^.\n]{0,40}\bscan\b[^.\n]{0,25}\b(?:pin|payment|paisa|money)\b"]),
 dict(id="MARKETPLACE_OFFICER", label="Buyer/seller 'army officer' or advance-payment story", group="Social Engineering", cat="marketplace_qr", weight=20,
      why="Fake buyers on classifieds often claim to be posted soldiers or officers and push unusual payment steps.",
      patterns=[
        r"\b(?:army|crpf|cisf|bsf|air ?force|navy|military)\b[^.\n]{0,40}\b(?:officer|posted|transfer\w*|canteen|jawan)\b",
        r"\b(?:olx|quikr|facebook marketplace)\b[^\n]{0,70}\b(?:advance|buy|pay|payment)\b"]),
 dict(id="TECH_SUPPORT_VIRUS", label="Fake virus / device-infected alert", group="Social Engineering", cat="remote_access", weight=26,
      why="Claims your phone or computer is infected to push a call to 'support' or an app install that gives access to the device.",
      patterns=[
        r"\b(?:virus(?:es)?|malware|trojan|spyware|hacked|infected)\b[^.\n]{0,40}\b(?:device|phone|computer|laptop|pc|system|account)\b",
        r"\b(?:device|phone|computer|laptop|pc|system)\b[^.\n]{0,40}\b(?:infected|hacked|compromised|at risk)\b",
        r"\bantivirus\b[^.\n]{0,30}\b(?:expired|expires|renew\w*)\b",
        r"\bmicrosoft\b[^.\n]{0,30}\bsupport\b",
        r"\bdo not (?:switch off|restart|shut ?down)\b"]),
 dict(id="UTILITY_DISCONNECTION", label="Utility / service disconnection threat", group="Pressure & Threat", cat=None, weight=22,
      why="Threatens to cut gas, water, broadband, DTH or a mobile connection over an 'unpaid bill' unless you act now.",
      patterns=[
        r"\b(?:gas|lpg|water|broadband|internet|dth|postpaid|mobile|fastag|connection|service|supply)\b[^.\n]{0,60}\b(?:disconnect\w*|discontinu\w*|disabled|deactivat\w+|barred|stopped|cut|blocked|suspended|terminated)\b[^.\n]{0,40}\b(?:today|tonight|tomorrow|unpaid|bill|due|pending)\b"]),
 dict(id="PERSONAL_DATA_REQUEST", label="Asks you to send ID / card / bank details", group="Credential Theft", cat="phishing", weight=20, neutralize=True,
      why="Asking for Aadhaar, PAN, card or bank details by message is how identity and account takeover frauds start.",
      patterns=[
        r"\b(?:send|share|submit|provide|give|reply with|upload|whatsapp)\b[^.\n]{0,35}\b(?:aadhaar|aadhar|pan(?: card)?|card number|cvv|expiry|bank details|account details|account number|selfie|photo id|passport|upi pin|atm pin|password)\b",
        r"\b(?:enter|type|confirm)\b[^.\n]{0,25}\b(?:password|passcode|login (?:id|details)|card details)\b"]),
 dict(id="SECURITY_ALERT_BAIT", label="Fake 'unusual activity' security alert", group="Credential Theft", cat="phishing", weight=16,
      why="A scary 'suspicious login / unusual activity' alert is used to make you click a fake sign-in page.",
      patterns=[
        r"\b(?:unusual|suspicious|unauthori[sz]ed|malicious)\s+(?:activity|log[- ]?in|sign[- ]?in|access|attempt)s?\b",
        r"\byour\s+(?:account|device|phone|number)\b[^.\n]{0,25}\b(?:compromised|hacked|at risk)\b"]),
 dict(id="CHAT_REDIRECT", label="Pushes you onto WhatsApp / Telegram", group="Social Engineering", cat=None, weight=10,
      why="Moves the conversation to a private chat the sender controls, away from official channels.",
      patterns=[
        r"\b(?:message|msg|text|contact|chat|dm|apply|reach|connect|join|whatsapp)\b[^.\n]{0,20}\b(?:on|via|at|through|us on|me on)\s+(?:whatsapp|telegram)\b",
        r"\b(?:whatsapp|telegram)\b[^.\n]{0,12}\b(?:now|karein|karo|kare)\b"]),
 dict(id="DONATION_APPEAL", label="Urgent donation / relief-fund appeal", group="Lure & Reward", cat="charity_fake", weight=12,
      why="Emotional appeals for donations to a personal UPI ID are a common fake-charity lure.",
      patterns=[r"\b(?:donat\w+|relief fund|help the needy|save (?:lives|a child))\b"]),
 dict(id="WRONG_TRANSFER", label="'Sent money by mistake, please return it' story", group="Payment Demand", cat="upi_payment", weight=30,
      why="A stranger says they paid you by mistake and asks you to send it back. Scammers use fake or reversible credits so you lose real money.",
      patterns=[
        r"\bby\s+mistake\b[^\n]{0,80}\b(?:return|refund|send back|transfer back|give back)\b",
        r"\b(?:return|send back|refund|give back)\b[^\n]{0,40}\b(?:wrongly|mistakenly|by mistake)\b",
        r"\bwrong(?:ly)?\s+(?:transfer|transaction|payment|number)\b[^\n]{0,80}\b(?:return|refund|send back)\b"]),
 dict(id="WINDFALL_SHARE", label="Unclaimed-funds / inheritance windfall offer", group="Lure & Reward", cat="lottery", weight=30,
      why="A stranger offers a share of dormant, unclaimed or inherited money — an advance-fee con that ends in 'taxes' and 'transfer charges'.",
      patterns=[
        r"\b(?:dormant|unclaimed|abandoned|inheritance|deceased)\b[^.\n]{0,50}\b(?:account|balance|funds?|money|estate|amount)\b",
        r"\b(?:split|share)\b[^.\n]{0,15}\b(?:50[- ]?50|equally|\d+\s?%)\b",
        r"\bnext of kin\b",
        r"\b(?:million|lakh|crore)s?\b[^.\n]{0,30}\b(?:transfer|beneficiary|inherit\w*)\b"]),
 dict(id="UNKNOWN_APPROACH", label="Stranger approach ('got your number from...')", group="Social Engineering", cat=None, weight=12,
      why="Scammers open with a vague reason for contacting you; genuine businesses already know who you are.",
      patterns=[
        r"\b(?:got|found|received|took)\s+your\s+(?:number|contact|details)\b[^.\n]{0,25}\b(?:from|through|via)\b",
        r"\bi\s+(?:am|m)\s+(?:a\s+|an\s+|the\s+)?(?:bank manager|lawyer|barrister|diplomat|army officer|doctor)\b"]),
 dict(id="UNEXPECTED_CHARGE", label="Unexpected charge + 'if not you, call' bait", group="Social Engineering", cat="refund", weight=20,
      why="Shows a surprise purchase or renewal and tells you to phone a 'desk' to cancel it — the call connects you to the scammer.",
      patterns=[
        r"\b(?:charged|debited|renewed|renewing|deducted|purchase|order|payment|subscription)\b[^.\n]{0,60}\b(?:if (?:this was )?not you|if you did not|if you don't recognize|not authori[sz]ed)\b[^\n]{0,80}\b(?:call|contact|dial|cancel)\b"]),
 dict(id="ROMANCE_ADVANCE", label="Overseas romance / gift-parcel story", group="Social Engineering", cat="romance_advance", weight=26,
      why="A lonely stranger abroad promises a gift or money and then asks for 'shipping' or 'customs' payments — a romance advance-fee scam.",
      patterns=[
        r"\b(?:lonely|widow(?:er)?|single)\b[^.\n]{0,60}\b(?:soldier|army|doctor|engineer|oil rig|abroad|syria|afghanistan|london|usa)\b",
        r"\b(?:soldier|army|diplomat)\b[^.\n]{0,60}\b(?:syria|afghanistan|iraq|yemen|abroad|overseas|deployed)\b",
        r"\b(?:send|ship)\w*\s+you\b[^.\n]{0,25}\b(?:box|parcel|gift|package)\b[^.\n]{0,40}\b(?:money|gold|cash|funds|pounds|dollars|jewel\w*)\b",
        r"\b(?:box|trunk|parcel)\s+of\s+(?:money|gold|cash|dollars)\b",
        r"\bi (?:love|miss|need) you\b[^.\n]{0,40}\b(?:send|pay|gift|parcel|money)\b",
        r"\bgift\b[^.\n]{0,30}\b(?:pounds|dollars|usd|euros?)\b"]),
]
RULES += NEW_RULES

# ---- Hindi / Marathi / Hinglish coverage (no \\b: it is ASCII-only, so Devanagari patterns use plain adjacency) ----
EXTRA = {
 "ELECTRICITY_DISCONNECTION": [r"(?:बिजली|वीज)[^.\n।]{0,40}(?:कट|कटा|काट|बंद|डिस्कनेक्ट|खंडित|खंडीत)", r"\bbijli\b[^.\n]{0,90}\b(?:kat|kata|band|cut|disconnect)\w*", r"\b(?:light|bijli|connection|meter)\b[^.\n]{0,60}\bkat\s*(?:jay\w*|jaa\w*|di\w*|dega|degi)\b"],
 "URGENCY": [r"(?:आज रात|तुरंत|अभी|आज ही|आजच|ताबडतोब)", r"\b(?:turant|abhi|aaj raat|jaldi|aajach)\b"],
 "KYC_UPDATE": [r"केवाईसी"],
 "LOTTERY_PRIZE": [r"(?:लॉटरी|इनाम|लकी ड्रॉ)"],
 "ACCOUNT_SUSPENSION": [r"(?:खाता|अकाउंट|खाते)[^.\n।]{0,25}(?:बंद|ब्लॉक|निलंबित)"],
 "OTP_REQUEST": [r"(?:ओटीपी|otp)[^.\n।]{0,20}(?:बताएं|बताइए|शेयर|भेजें|दें)"],
 "UPI_PAYMENT_REQUEST": [r"(?:भुगतान|जमा)\s*(?:करें|कर दें|करो)"],
 "FAKE_SUPPORT": [r"(?:कॉल करें|संपर्क करें|फोन करें)"],
}
for _r in RULES:
    _r["patterns"] = list(_r["patterns"]) + EXTRA.get(_r["id"], [])

# phrases that *warn against* a scam; blanked out before OTP_REQUEST is evaluated
NEUTRALIZERS = [
  r"\b(?:do not|don't|dont|never|not)\s+(?:to\s+)?(?:share|disclose|give|tell|reveal)\b[^.\n]{0,60}\b(?:otp|pin|cvv|password|passcode|code)\b[^.\n]{0,30}",
  r"\b(?:otp|pin|cvv|password)\b[^.\n]{0,20}\b(?:is|are)\s+(?:confidential|secret|private)\b",
  # awareness / warning sentences ("never install such apps", "fraudsters ask you to ...") must not count as the scam itself
  r"\b(?:do not|don't|dont|never|avoid)\s+(?:to\s+)?(?:install|download|open|click)\b[^.\n;,:]{0,40}",
  r"\b(?:fraudsters?|scammers?|cheats|criminals)\b[^.\n;,]{0,110}",
]
LEGIT_SIGNALS = dict(
  otp_warning=dict(label="Contains an anti-fraud warning (\"do not share OTP\")", points=-6),
  passive_txn=dict(label="Passive transaction notification format (no ask)", points=-8,
      pattern=r"\b(?:debited|credited)\b[^.\n]{0,80}\b(?:a/c|acct|account|xx\d{2,4})\b"),
  official_domain=dict(label="Link points to the organisation's official domain", points=-10),
)

CATEGORIES = {
  "electricity": dict(label="Electricity Disconnection Scam", noun="electricity scam", short="ELEC"),
  "apk_malware": dict(label="APK Malware Distribution", noun="APK malware", short="APK"),
  "lottery": dict(label="Lottery / Prize Scam", noun="lottery scam", short="LOTT"),
  "investment": dict(label="Investment Fraud", noun="investment fraud", short="INVT"),
  "banking_kyc": dict(label="Banking / KYC Fraud", noun="banking/KYC fraud", short="BANK"),
  "upi_payment": dict(label="UPI Payment Fraud", noun="UPI payment fraud", short="UPI"),
  "courier": dict(label="Courier / Customs Scam", noun="courier scam", short="COUR"),
  "govt_impersonation": dict(label="Government Impersonation / Digital Arrest", noun="government-impersonation", short="GOVT"),
  "job_task": dict(label="Task / Job Scam", noun="task/job scam", short="TASK"),
  "refund": dict(label="Refund / Cashback Scam", noun="refund scam", short="RFND"),
  "remote_access": dict(label="Remote-Access / Tech-Support Scam", noun="remote-access scam", short="RMT"),
  "phishing": dict(label="Generic Phishing", noun="phishing", short="PHSH"),
  "loan_fraud": dict(label="Fake Loan / Loan-App Harassment", noun="loan fraud", short="LOAN"),
  "family_emergency": dict(label="Family / Friend Impersonation", noun="impersonation scam", short="KIN"),
  "sextortion_blackmail": dict(label="Blackmail / Sextortion", noun="blackmail scam", short="BLKM"),
  "marketplace_qr": dict(label="Marketplace / QR-Code Payment Scam", noun="QR payment scam", short="QRPY"),
  "charity_fake": dict(label="Fake Charity / Donation Appeal", noun="charity scam", short="CHAR"),
  "romance_advance": dict(label="Romance / Overseas Gift Scam", noun="romance scam", short="ROMA"),
  "none": dict(label="No scam pattern detected", noun="benign", short="NONE"),
}

# category-specific advice. {user} = for the recipient, {inv} = for investigators
ADVICE = {
 "_common_user": [
   "Do not click any link, call back, or reply. Treat every identifier in the message as untrusted.",
   "Never share OTP, UPI PIN, CVV or passwords — no genuine bank, utility or agency asks for them.",
   "Keep the original message (do not delete it) and take a screenshot as evidence.",
   "Report at the National Cyber Crime Helpline 1930 or on the cybercrime.gov.in portal; report SMS/calls via Sanchar Saathi (Chakshu)."],
 "_common_inv": [
   "Preserve the raw message with headers/timestamps and hash it; record the chain of custody.",
   "Add the extracted identifiers to the case file and watch-list them for repeat sightings.",
   "Treat matches against the demo database as leads only — corroborate with verified sources before any attribution."],
 "loan_fraud": dict(
   user=["A real lender never asks you to pay a fee before the loan is paid out. Do not pay.", "Use only RBI-regulated banks and NBFCs. Never install a loan app from a link or give it access to your contacts and photos."],
   inv=["Collect the app package name, payment accounts and call-back numbers; loan-app rings reuse them.", "Report the app to CERT-In / the RBI Sachet portal and request takedown."]),
 "family_emergency": dict(
   user=["Call the person on their OLD number, or another family member, before sending any money.", "Ask a question only the real person can answer. Be extra careful when the message says 'do not call'."],
   inv=["Trace the UPI handle or account that receives the 'urgent' transfer and request a freeze.", "Check whether the same account appears in other victims' reports."]),
 "sextortion_blackmail": dict(
   user=["Do not pay. Paying almost always leads to more demands. Stop replying, block the number and take screenshots.", "Report at 1930 or cybercrime.gov.in. If intimate images are involved, StopNCII.org can help block their spread."],
   inv=["Preserve call recordings, screenshots and chat exports with timestamps.", "Request account and subscriber details for the number and payment handle; check for links to other victims."]),
 "marketplace_qr": dict(
   user=["You never need to enter your UPI PIN or scan a QR code to RECEIVE money. Doing so sends money out.", "Be careful with buyers who insist on 'advance' or claim to be a posted army officer."],
   inv=["Trace the QR / collect-request payee and request a freeze.", "Check the classified listing account for other victims."]),
 "romance_advance": dict(
   user=["Never pay 'shipping', 'customs' or 'release' fees to someone you have only met online. The gift or money does not exist.", "Stop contact, block the profile and report it at 1930 or cybercrime.gov.in."],
   inv=["Trace the fee-payment accounts and the profile/phone used; romance rings reuse mule accounts and photos."]),
 "charity_fake": dict(
   user=["Donate only through the charity's official website or app. Check the organisation's registration before paying a personal UPI ID."],
   inv=["Trace the UPI handle; check for the same handle in other 'relief fund' messages."]),
 "electricity": dict(
   user=["Verify any dues only through the official provider app/website or the number printed on your bill.", "Electricity boards do not disconnect supply via a personal mobile number or UPI ID."],
   inv=["Request KYC/CDR for the call-back number from the telecom operator under due process.", "Send a UPI VPA freeze/hold request via the bank's nodal officer for the payment handle.", "Raise a domain takedown / registrar abuse request for the look-alike utility domain."]),
 "apk_malware": dict(
   user=["Do not install any .apk from a message. If already installed: switch to airplane mode, uninstall, and change banking passwords from a clean device.", "Call your bank to block cards/UPI if the app was opened."],
   inv=["Acquire the APK safely in an isolated analysis environment; hash it (SHA-256) and extract C2 endpoints and permissions.", "Share the hash and hosting domain with CERT-In / hosting provider for takedown."]),
 "lottery": dict(
   user=["You cannot win a lottery you never entered. Any 'fee' to release a prize is a scam."],
   inv=["Trace the processing-fee payment handle/account; request freeze via the bank.", "Cluster by email and WhatsApp number — these campaigns reuse them across victims."]),
 "investment": dict(
   user=["Guaranteed or daily returns are not real. Check SEBI registration of any adviser on the official SEBI site.", "Do not transfer money to personal accounts for 'trading'."],
   inv=["Request account opening KYC for the beneficiary account and IFSC branch details.", "Map mule-account reuse across complaints; coordinate with the bank for a lien."]),
 "banking_kyc": dict(
   user=["Banks never ask for KYC updates through links in SMS. Contact your branch or use the official app.", "If you entered details, call your bank immediately to block the account/cards."],
   inv=["Report the phishing domain to the registrar and to the impersonated bank's fraud team.", "Check the domain for shared hosting/IP with other reported phishing pages."]),
 "upi_payment": dict(
   user=["Never approve an unexpected UPI 'collect' request — a PIN is only needed to SEND money.", "Dispute the transaction with your bank within 3 days if a payment was made."],
   inv=["Request VPA registration details and transaction trail from the PSP/bank.", "Look for the VPA across other incidents — repeat handles are strong leads."]),
 "courier": dict(
   user=["Courier firms do not collect 'redelivery' fees through unknown links. Track using the official site with your AWB number."],
   inv=["Check the sender and link domain against other courier-themed incidents.", "Notify the impersonated courier's abuse desk."]),
 "govt_impersonation": dict(
   user=["There is no such thing as a 'digital arrest'. Police and agencies never demand money or video-call interrogation.", "Disconnect, and speak to a trusted family member. Call 1930 immediately if money was sent."],
   inv=["Treat as high-priority coercion fraud; preserve call logs and any video-call details.", "Request immediate freeze of any destination accounts/VPAs given to the victim."]),
 "job_task": dict(
   user=["Genuine employers do not pay for 'likes' or ask you to deposit money to unlock tasks. Leave the group and block."],
   inv=["Map Telegram/WhatsApp handles and payment accounts across victims; these ring structures reuse mule accounts."]),
 "refund": dict(
   user=["Refunds are credited automatically; you never need to click a link or share an OTP to receive money."],
   inv=["Check the link domain against known refund-themed phishing and bank-impersonation clusters."]),
 "remote_access": dict(
   user=["Never install AnyDesk/TeamViewer-style tools for a caller. If done, uninstall, disconnect from the internet and call your bank."],
   inv=["Collect the remote-tool session ID if present; request logs from the vendor under legal process."]),
 "phishing": dict(
   user=["Visit the organisation's site by typing its address yourself; do not use the link provided."],
   inv=["Submit the URL to Safe Browsing / phishing-takedown feeds from an isolated environment."]),
 "none": dict(user=["No scam pattern detected, but remain cautious with unsolicited messages."], inv=["No action required unless context suggests otherwise."]),
}

# ----------------------------------------------------------------------------
# Organisations that scammers commonly impersonate
# ----------------------------------------------------------------------------
def org(id, name, cat, aliases, domains=(), tokens=(), gov=False):
    return dict(id=id, name=name, cat=cat, aliases=list(aliases), domains=list(domains), tokens=list(tokens), gov=gov)

ORGS = [
 # banks
 org("sbi","State Bank of India","bank",["sbi","state bank of india","yono sbi","yono"],["sbi.co.in","onlinesbi.sbi","sbicard.com","sbi.bank.in","sbi"],["sbi","yono"]),
 org("hdfc","HDFC Bank","bank",["hdfc bank","hdfc"],["hdfcbank.com","hdfc.com"],["hdfc"]),
 org("icici","ICICI Bank","bank",["icici bank","icici"],["icicibank.com"],["icici"]),
 org("axis","Axis Bank","bank",["axis bank"],["axisbank.com"],["axisbank"]),
 org("pnb","Punjab National Bank","bank",["punjab national bank","pnb"],["pnbindia.in"],["pnb"]),
 org("bob","Bank of Baroda","bank",["bank of baroda"],["bankofbaroda.in","bankofbaroda.com"],["bankofbaroda"]),
 org("kotak","Kotak Mahindra Bank","bank",["kotak mahindra","kotak bank","kotak"],["kotak.com"],["kotak"]),
 org("canara","Canara Bank","bank",["canara bank"],["canarabank.com"],["canarabank"]),
 org("union","Union Bank of India","bank",["union bank of india","union bank"],["unionbankofindia.co.in"],["unionbank"]),
 org("idfc","IDFC FIRST Bank","bank",["idfc first","idfc bank","idfc"],["idfcfirstbank.com"],["idfc"]),
 org("yes","Yes Bank","bank",["yes bank"],["yesbank.in"],["yesbank"]),
 org("indusind","IndusInd Bank","bank",["indusind bank","indusind"],["indusind.com"],["indusind"]),
 org("boi","Bank of India","bank",["bank of india"],["bankofindia.co.in"],["bankofindia"]),
 # financial institutions / wallets / regulators
 org("paytm","Paytm","financial",["paytm"],["paytm.com"],["paytm"]),
 org("phonepe","PhonePe","financial",["phonepe"],["phonepe.com"],["phonepe"]),
 org("gpay","Google Pay","financial",["google pay","gpay"],["pay.google.com"],["gpay"]),
 org("npci","NPCI / BHIM","financial",["npci","bhim"],["npci.org.in","bhimupi.org.in"],["npci","bhim"]),
 org("rbi","Reserve Bank of India","financial",["reserve bank of india","rbi"],["rbi.org.in"],["rbi"],gov=True),
 org("sebi","SEBI","financial",["sebi"],["sebi.gov.in"],["sebi"],gov=True),
 org("lic","Life Insurance Corporation","financial",["life insurance corporation","lic"],["licindia.in"],["licindia"]),
 org("bajaj","Bajaj Finance","financial",["bajaj finance","bajaj finserv"],["bajajfinserv.in","bajajfinance.in"],["bajaj"]),
 org("zerodha","Zerodha","financial",["zerodha"],["zerodha.com"],["zerodha"]),
 # government
 org("incometax","Income Tax Department","government",["income tax department","income tax dept","income tax","it department","cbdt"],["incometax.gov.in","incometaxindia.gov.in"],["incometax","itd","cbdt"],gov=True),
 org("uidai","UIDAI (Aadhaar)","government",["uidai"],["uidai.gov.in"],["uidai","aadhaar","aadhar"],gov=True),
 org("epfo","EPFO","government",["epfo","epf office","provident fund"],["epfindia.gov.in","epfo.gov.in"],["epfo","epf"],gov=True),
 org("gst","GST Department","government",["gst department","gst portal"],["gst.gov.in"],["gst"],gov=True),
 org("trai","TRAI / Dept. of Telecommunications","government",["trai","department of telecommunications"],["trai.gov.in","dot.gov.in"],["trai"],gov=True),
 org("cbi","CBI","government",["cbi","central bureau of investigation"],["cbi.gov.in"],["cbi"],gov=True),
 org("ncb","Narcotics Control Bureau","government",["narcotics control bureau","ncb"],["narcoticsindia.nic.in"],["ncb"],gov=True),
 org("ed","Enforcement Directorate","government",["enforcement directorate"],["enforcementdirectorate.gov.in"],["enforcementdirectorate"],gov=True),
 org("cybercrime","Cyber Crime Cell","government",["cyber crime cell","cybercrime cell","cyber crime branch","cyber cell","cyber crime","cybercrime"],["cybercrime.gov.in"],["cybercrime"],gov=True),
 org("customs","Customs Department","government",["customs department","indian customs"],["icegate.gov.in"],["customs"],gov=True),
 org("rto","RTO / Parivahan","government",["parivahan","regional transport office"],["parivahan.gov.in"],["parivahan","rto"],gov=True),
 org("passport","Passport Seva","government",["passport seva","passport office"],["passportindia.gov.in"],["passport"],gov=True),
 # courier
 org("indiapost","India Post","courier",["india post","indiapost","speed post"],["indiapost.gov.in"],["indiapost"],gov=True),
 org("fedex","FedEx","courier",["fedex"],["fedex.com"],["fedex"]),
 org("dhl","DHL","courier",["dhl"],["dhl.com"],["dhl"]),
 org("bluedart","Blue Dart","courier",["blue dart","bluedart"],["bluedart.com"],["bluedart"]),
 org("dtdc","DTDC","courier",["dtdc"],["dtdc.in","dtdc.com"],["dtdc"]),
 org("delhivery","Delhivery","courier",["delhivery"],["delhivery.com"],["delhivery"]),
 org("ecom","Ecom Express","courier",["ecom express"],["ecomexpress.in"],["ecomexpress"]),
 org("xpressbees","Xpressbees","courier",["xpressbees"],["xpressbees.com"],["xpressbees"]),
 # utilities (electricity)
 org("msedcl","MSEDCL (Mahavitaran)","utility",["msedcl","mahadiscom","mahavitaran","mseb"],["mahadiscom.in"],["msedcl","mseb","mahadiscom","mahavitaran"]),
 org("electricity_dept","Electricity Department / Board","utility",["electricity department","electricity dept","electricity board","power department","power distribution","vidyut","discom"],[],["electricity","bijli","vidyut","discom"],gov=True),
 org("bescom","BESCOM","utility",["bescom"],["bescom.co.in"],["bescom"]),
 org("tatapower","Tata Power","utility",["tata power"],["tatapower.com"],["tatapower"]),
 org("adani_elec","Adani Electricity","utility",["adani electricity"],["adanielectricity.com"],["adanielectricity"]),
 org("bses","BSES","utility",["bses"],["bsesdelhi.com"],["bses"]),
 org("tneb","TNEB / TANGEDCO","utility",["tneb","tangedco"],["tnebnet.org"],["tneb","tangedco"]),
 org("uppcl","UPPCL","utility",["uppcl"],["uppcl.org"],["uppcl"]),
 # telecom / e-commerce
 org("jio","Reliance Jio","telecom",["jio"],["jio.com"],["jio"]),
 org("airtel","Airtel","telecom",["airtel"],["airtel.in"],["airtel"]),
 org("vi","Vodafone Idea","telecom",["vodafone idea"],["myvi.in"],["vodafone"]),
 org("bsnl","BSNL","telecom",["bsnl"],["bsnl.co.in"],["bsnl"]),
 org("amazon","Amazon","ecommerce",["amazon"],["amazon.in","amazon.com"],["amazon"]),
 org("flipkart","Flipkart","ecommerce",["flipkart"],["flipkart.com"],["flipkart"]),
]

SHORTENERS = ["bit.ly","tinyurl.com","t.co","goo.gl","is.gd","cutt.ly","rb.gy","shorturl.at","ow.ly","rebrand.ly","tiny.cc","s.id","t.ly","bit.do","lnkd.in","buff.ly","v.gd","clck.ru","qr.net","u.to","shorte.st","tr.ee","l.ead.me","shrtco.de","rebrand.ly","short.io","bl.ink","wa.me","t.me","telegram.me","chat.whatsapp.com","fb.me","amzn.to","youtu.be"]
MESSAGING_HOSTS = ["wa.me","t.me","telegram.me","chat.whatsapp.com"]
FREE_MAIL = ["gmail.com","yahoo.com","yahoo.in","outlook.com","hotmail.com","rediffmail.com","proton.me","protonmail.com","icloud.com","live.com","aol.com","mail.com"]
SUSPICIOUS_TLDS = ["xyz","top","icu","vip","club","site","online","click","link","live","shop","buzz","cfd","sbs","tk","ml","ga","cf","gq","rest","monster","bond","life","today","work","support","fit","cyou","skin","quest"]
# TLDs allowed for bare (scheme-less) domain detection. Word-like TLDs are excluded to avoid "now.Click" false positives.
BARE_TLDS = ["com","in","net","org","co","io","me","info","biz","xyz","top","icu","vip","club","site","online","shop","store","app","cc","tk","ml","ga","cf","gq","ru","cn","us","uk","ae","pk","bd","ly","gl","to","ws","pw","cfd","sbs","buzz","edu","gov","int","ai","tv","fm","dev","cloud"]
# all TLDs accepted when a scheme / www. prefix makes it unambiguous
URL_TLDS_EXTRA = ["click","link","live","life","today","work","support","fit","cyou","skin","quest","rest","monster","bond","one","help","pay","call","page","website","space","tech","digital","world","email","zip","mov"]
SECOND_LEVEL = ["co.in","gov.in","nic.in","org.in","net.in","ac.in","edu.in","res.in","co.uk","org.uk","ac.uk","gov.uk","com.au","com.br","co.za","com.pk","com.bd","co.id","com.sg","com.my","co.jp","com.cn","co.nz","com.np"]
LURE_DOMAIN_TOKENS = ["kyc","bill","pay","secure","verify","update","login","refund","claim","reward","rewards","prize","lottery","electricity","power","bijli","customs","delivery","track","redeliver","helpdesk","support","care","official","portal","account","bonus","offer"]

UPI_HANDLES = {
 "okaxis":"Axis Bank (Google Pay)","oksbi":"State Bank of India (Google Pay)","okhdfcbank":"HDFC Bank (Google Pay)","okicici":"ICICI Bank (Google Pay)",
 "ybl":"PhonePe (Yes Bank)","ibl":"PhonePe (ICICI Bank)","axl":"PhonePe (Axis Bank)","paytm":"Paytm Payments Bank","apl":"Amazon Pay (Axis Bank)",
 "upi":"BHIM UPI","sbi":"State Bank of India","hdfcbank":"HDFC Bank","icici":"ICICI Bank","axisbank":"Axis Bank","pnb":"Punjab National Bank",
 "fbl":"Federal Bank","ikwik":"MobiKwik","freecharge":"Freecharge (Axis Bank)","yesbank":"Yes Bank","airtel":"Airtel Payments Bank","postbank":"India Post Payments Bank",
 "rbl":"RBL Bank","cnrb":"Canara Bank","okbizaxis":"Axis Bank (Google Pay Business)","jupiteraxis":"Jupiter (Axis Bank)","kotak":"Kotak Mahindra Bank",
 "idfcbank":"IDFC FIRST Bank","indus":"IndusInd Bank","barodampay":"Bank of Baroda","unionbank":"Union Bank of India","aubank":"AU Small Finance Bank",
 "dbs":"DBS Bank","hsbc":"HSBC","sc":"Standard Chartered","pingpay":"Pingpay","slice":"Slice","jio":"Jio Payments Bank","ezetap":"Ezetap","waaxis":"WhatsApp Pay (Axis)","wahdfcbank":"WhatsApp Pay (HDFC)"}

IFSC_BANKS = {"SBIN":"State Bank of India","HDFC":"HDFC Bank","ICIC":"ICICI Bank","UTIB":"Axis Bank","PUNB":"Punjab National Bank","KKBK":"Kotak Mahindra Bank","BARB":"Bank of Baroda","CNRB":"Canara Bank","UBIN":"Union Bank of India","IDIB":"Indian Bank","YESB":"Yes Bank","INDB":"IndusInd Bank","IOBA":"Indian Overseas Bank","BKID":"Bank of India","MAHB":"Bank of Maharashtra","CBIN":"Central Bank of India","FDRL":"Federal Bank","KARB":"Karnataka Bank","SIBL":"South Indian Bank","IDFB":"IDFC FIRST Bank","RATN":"RBL Bank","PYTM":"Paytm Payments Bank","AIRP":"Airtel Payments Bank","IPOS":"India Post Payments Bank","SCBL":"Standard Chartered","HSBC":"HSBC","CITI":"Citibank","DBSS":"DBS Bank","ESFB":"Equitas Small Finance Bank","UCBA":"UCO Bank","JAKA":"J&K Bank","TMBL":"Tamilnad Mercantile Bank","DLXB":"Dhanlaxmi Bank","CIUB":"City Union Bank","AUBL":"AU Small Finance Bank","FINO":"Fino Payments Bank","JSFB":"Jana Small Finance Bank","UJVN":"Ujjivan Small Finance Bank"}

# identifier weights used for cross-incident confidence (noisy-OR)
MATCH_WEIGHTS = dict(bank_account=0.90, upi=0.85, url=0.85, short_url=0.85, phone=0.80, email=0.70, domain=0.55, ip=0.50, ifsc=0.25)

DOC = dict(
  version="1.0.0",
  thresholds=dict(medium=30, high=60, compress_above=70, compress_scale=40),
  rules=RULES, neutralizers=NEUTRALIZERS, legit=LEGIT_SIGNALS, categories=CATEGORIES, advice=ADVICE, orgs=ORGS,
  shorteners=SHORTENERS, messaging_hosts=MESSAGING_HOSTS, free_mail=FREE_MAIL, suspicious_tlds=SUSPICIOUS_TLDS,
  bare_tlds=BARE_TLDS, url_tlds_extra=URL_TLDS_EXTRA, second_level=SECOND_LEVEL, lure_domain_tokens=LURE_DOMAIN_TOKENS,
  upi_handles=UPI_HANDLES, ifsc_banks=IFSC_BANKS, match_weights=MATCH_WEIGHTS,
)

if __name__ == "__main__":
    out = pathlib.Path(__file__).resolve().parent.parent / "shared" / "knowledge.json"
    out.write_text(json.dumps(DOC, ensure_ascii=False, indent=1), encoding="utf-8")
    print("wrote", out, len(RULES), "rules,", len(ORGS), "orgs")
