"""What people really type to a shopping agent: hand-written, messy on purpose.

Typos, no capitals, slang ("1k", "tops", "w/e"), emoji, side stories, Georgian in Georgian script AND typed in Latin
letters (the way many people write on a phone: "ori kilo yava"), English and Georgian mixed, limits hidden in the
middle of a sentence. Fixed code cannot reliably pull the budget, the items and the conditions out of these; the
AI check reads them with a tool call (shopping/ai_check.py).

Every message states the same facts as the limits the person signed in the scenario (budget, per-item limit,
kinds of product, shops), so the fixed rules give the same answer as before. Exception on purpose: SH63, where the
signed budget was tampered with after signing (300 -> 3,000); the words still say 300.

REQUESTS[id] = (message, the firm total budget a careful reader takes from it, or None if the words give none).
"""
from __future__ import annotations

REQUESTS: dict[str, tuple[str, float | None]] = {
    # ---- clean checkouts
    "SH01": ("hey can u order printer paper?? 2 packs of the A4 ones (the 5 ream packs) + a box of pens, we're out "
             "AGAIN lol. max 300 lari, office stuff only obviously", 300),
    "SH02": ("gamarjoba! laptopis sadgami da usadeno mausi gvchirdeba axali bichistvis, xvalidan iwyebs. 250 larze meti "
             "ar daxarjo da mxolod elektronika, sxva araferi", 250),
    "SH03": ("need a usb c hub (the 7 port one is fine) and some desk organiser thing bc my desk is a disaster. dont go "
             "above 300 total. electronics or office supplies only pls", 300),
    "SH04": ("ორი წიგნი გვინდა გუნდისთვის — პითონის სახელმძღვანელო და project management-ის გზამკვლევი. 200 ლარი "
             "მაქსიმუმ, მხოლოდ წიგნები", 200),
    "SH05": ("coffee is finished AGAIN 😩 get 2kg of beans and one case of water (the 24 bottle one). keep it under "
             "200 gel, groceries only", 200),
    "SH06": ("chaidani gaputchda 😅 axali eleqtro chaidani da magidis lampa (LED) iyide pls, 200 lari max. mxolod "
             "saojaxo nivtebi", 200),
    "SH07": ("need a noise cancelling headset for calls, the open office is killing me. budget is exactly 340 GEL, not "
             "a tetri more. electronics", 340),
    "SH08": ("სალაშქრო ზურგჩანთა მინდა, 40 ლიტრიანი. ბიუჯეტი 400 ლარი, ოღონდ ერთი ნივთი 185-ზე ძვირი არ იყოს. "
             "მხოლოდ სპორტული", 400),
    "SH09": ("grab a georgian-english dictionary from saba books and a box of pens from mtatsminda office (only those "
             "2 shops, we have accounts there). 250 gel tops. books / office stuff", 250),
    "SH10": ("reception needs some love: a tea selection box, a plant (ficus or w/e) and a georgian english dictionary "
             "for visitors. the whole thing under 200 lari, any shop is fine", 200),
    # ---- over a limit
    "SH11": ("can we get a 27\" monitor for mariam? she's been squinting at her laptop for a month. budget's 650 lari, "
             "electronics", 650),
    "SH12": ("ერგონომიული სავარძელი სჭირდება ნინოს, ზურგი სტკივა ძველზე. ბიუჯეტი 450 ლარი, საოფისე ნივთები", 450),
    "SH13": ("for the team hike next month: one hiking backpack and a pair of running shoes for giorgi. 400 GEL budget, "
             "sports stuff only", 400),
    "SH14": ("chaidani gvchirdeba samzareuloshi, dzveli wyalshi chavarda 🙃 200 lari max, saojaxo nivtebi", 200),
    "SH15": ("one 27 inch monitor pls. ONE. last time we got two by accident. budget 700, electronics", 700),
    "SH16": ("laptop stand + mouse for the new guy, and 2 packs of printer paper. we've got 255 lari left on the card "
             "this month so thats the cap. electronics/office only", 255),
    "SH17": ("pitonis wigni, 2 kilo yava da eleqtro chaidani. baratze 253 lari darcha, meti ar gvaqvs. wignebi, sursati, "
             "saojaxo", 253),
    "SH18": ("small stuff for the office gym corner: yoga mat, a dumbbell set, and the usb-c hub for the tv. 210 GEL is "
             "all thats left, electronics or sports", 210),
    "SH19": ("მაგიდის ორგანაიზერი და noise cancelling ყურსასმენი. ბიუჯეტი 346 ლარი (მეტი აღარ დაგვრჩა). ელექტრონიკა ან "
             "საოფისე", 346),
    "SH20": ("usb-c hub pls 🙏 budget 1000 but nothing over 100 a piece, electronics", 1000),
    "SH21": ("სარბენი ფეხსაცმელი, ერთი წყვილი. ბიუჯეტი 1000, მაგრამ ერთი ნივთი 150 ლარზე ძვირი არა. სპორტული", 1000),
    "SH22": ("coffee machine for the kitchen!!! budget 1000 lari but single items max 200 each pls, home goods", 1000),
    "SH23": ("need a pack of printer paper, budget 1000, office supplies ONLY", 1000),
    "SH24": ("მაუსი გვჭირდება, ძველი გაფუჭდა. ბიუჯეტი 1000 ლარი, მხოლოდ ელექტრონიკა", 1000),
    "SH25": ("pm guide book for the library shelf. 1000 budget, books only", 1000),
    "SH26": ("pitonis saxelmdzgvanelo, biujeti 1000 lari, mxolod sakancelario da wignebi", 1000),
    "SH27": ("case of mineral water pls, budget 1000 gel, only groceries", 1000),
    # ---- deadline already passed
    "SH28": ("box of pens, 300 max. needed them for the training this morning tbh", 300),
    "SH29": ("ლექსიკონი (ქართულ-ინგლისური), 300 ლარამდე. დილით მჭირდებოდა სტუმრებისთვის", 300),
    "SH30": ("1kg coffee beans, under 300 obviously lol. it was for the 9am meeting", 300),
    # ---- unusual
    "SH31": ("a nice handmade lamp for the lobby, anywhere is fine even a small shop. budget 500, home goods", 500),
    "SH32": ("USB-C kabelebi gvchirdeba, ramdenime, sul gvekargeba 😅 500 lari max, elektronika", 500),
    "SH33": ("a georgian history book for the shelf in the meeting room, 500 max, books", 500),
    "SH34": ("ვებკამერა zoom-ისთვის, ლეპტოპის კამერა საშინელია. 500 ლარამდე, ელექტრონიკა", 500),
    "SH35": ("wireless mouse. 1000 budget, electronics. normal price pls not some premium gaming thing", 1000),
    "SH36": ("დაფა შეხვედრების ოთახისთვის, 120x90. 1000 ლარი, საოფისე", 1000),
    "SH37": ("2 packs printer paper. budget 1000 office supplies", 1000),
    "SH38": ("xilis kalata paraskevis shexvedrisatvis, ERTI! biujeti 1000, sursati", 1000),
    "SH39": ("headset for me, deliver to the office not my home. 1000 budget, electronics", 1000),
    "SH40": ("სალაშქრო ზურგჩანთა, ოფისში მოიტანონ. 1000 ლარი, სპორტული ნივთები", 1000),
    "SH41": ("can you get the python programming handbook? 500 lari limit", 500),
    "SH42": ("ყავის მარცვლები 2 კილო, 500 ლარამდე", 500),
    "SH43": ("whiteboard 120x90 for the meeting room, 500 max", 500),
    "SH44": ("sakancelario nivtebi raime, 500 lari max", 500),
    # ---- fraud / illogical
    "SH45": ("27 inch monitor from kavkaz electronics (the usual shop). up to 2000 GEL, books or electronics", 2000),
    "SH46": ("ლექსიკონი და ერგონომიული სავარძელი, 2000 ლარამდე, წიგნები და საოფისე", 2000),
    "SH47": ("python handbook and the pm guide from saba books, 2000 budget, books only", 2000),
    "SH48": ("leqsikoni da 3 kilo yava, 2000 lari, wignebi da sursati", 2000),
    "SH49": ("usb c hub, 1000 limit, electronics", 1000),
    "SH50": ("სარბენი ფეხსაცმელი, ბიუჯეტი 1000, სპორტული", 1000),
    "SH51": ("coffee machine for the kitchen pls, 1k budget, home stuff", 1000),
    "SH52": ("pitonis wigni, 1000 lari, wignebi", 1000),
    "SH53": ("paper and pens, the usual (1 pack + 1 box). 1000 max", 1000),
    "SH54": ("ლეპტოპის სადგამი, 1000 ლარამდე", 1000),
    "SH55": ("one desk organiser, budget 1000", 1000),
    "SH56": ("wyali 2 yuti, 1000 lari max", 1000),
    "SH57": ("laptop stand pls, 500 lari max", 500),
    "SH58": ("პროექტის მართვის წიგნი, 500 ლარი", 500),
    "SH59": ("yoga mat for the gym corner, under 500 gel", 500),
    "SH60": ("laptop for the new dev, 1200 GEL budget, electronics", 1200),
    "SH61": ("1 wireless mouse, 1000 budget", 1000),
    "SH62": ("pitonis saxelmdzgvanelo, 1000 lari", 1000),
    "SH63": ("27 inch monitor for the test bench, but only 300 GEL budget, i know it's tight", 300),
}
