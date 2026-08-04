use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};

fn main() {
    println!("=== Rust Mock Modem (tty0tty) ===");
    println!("Listening on /dev/smd1...");
    println!("ModemManager should connect to /dev/smd0");

    // Open the first half of the null-modem pair
    let port = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/smd1")
        .expect("Failed to open /dev/smd0. Did you load the tty0tty module?");

    let mut reader = BufReader::new(port);

    let mut buf = Vec::new();

    let mut echo_mode = false;
    let mut error_codes = true;
    let mut cops_num = true;

    loop {
        let bytes = reader.read_until(b'\r', &mut buf).expect("failed to read");

        eprintln!("read bytes = {bytes}, buf = {}", buf.escape_ascii());

        let cmd = buf.strip_suffix(&[b'\r']).expect("couln't remove new line");

        println!("{} ->", cmd.escape_ascii());

        let response = match cmd {
            b"AT" => "\r\nOK\r\n",
            // We assume ok
            b"ATV1" => "\r\nOK\r\n",
            // Echo mode
            b"ATE0" => {
                echo_mode = false;

                "\r\nOK\r\n"
            }
            b"ATE1" => {
                echo_mode = true;

                "\r\nOK\r\n"
            }
            // Not supported bu return ok
            b"AT%IPSYS?" => "\r\nOK\r\n",
            // boh
            b"AT+CGMI" => "\r\nRustMock\r\nOK\r\n",
            // Modem interface info
            b"ATI" => "\r\nRust Mock Modem v1.0\r\nOK\r\n",
            // Model model maybe?
            b"AT+CGMM" => "\r\nMockModem 2000\r\nOK\r\n",
            // Firmaware
            b"AT+CGMR" => "\r\nRUST_MOCK_MODEM_v0.1.0\r\nOK\r\n",
            // Sim card status
            b"AT+CPIN?" => "\r\n+CPIN: READY\r\nOK\r\n",
            // Signal quality
            b"AT+CSQ" => "\r\n+CSQ: 22,99\r\n\r\nOK\r\n",
            // GPRS Attachment Status
            b"AT+CGATT?" => "\r\n+CGATT: 1\r\n\r\nOK\r\n",
            // Serial number
            b"AT+CGSN" => "\r\n123456789\n\r\nOK\r\n",
            // Current network technology
            b"AT*CNTI=2" => "\r\n*CNTI: 2,LTE\r\nOK\r\n",
            // Reporting for 4G LTE or 5g net registration
            b"AT+CEREG=?" => "\r\n+CEREG: (0-3)\r\n\r\nOK\r\n",
            b"AT+C5GREG=?" => "\r\n+C5GREG: (0-3)\r\n\r\nOK\r\n",
            // Error code in errors
            b"AT+CMEE=1" => {
                error_codes = true;

                "\r\nOK\r\n"
            }
            // Classic hayes modem config
            // 1. Verbose calls
            // 2. Data carrier detection
            b"ATX4" | b"AT&C1" => "\r\nOK\r\n",
            // Cellular network technologies
            b"AT+WS46=?" => "\r\n+WS46: (12,22,25,28,29)\r\n\r\nOK\r\n",
            // Character set
            b"AT+CSCS=?" => "\r\n+CSCS: (\"UTF-8\", \"GSM\",\"IRA\",\"HEX\")\r\n\r\nOK\r\n",
            b"AT+CSCS=\"UTF-8\"" => "\r\nOK\r\n",
            b"AT+CSCS?" => "\r\n\"UTF-8\"\r\n\r\nOK\r\n",
            // How many APN (Access Point Name) profiles can you store, and what IP protocols do you support
            b"AT+CGDCONT=?" => {
                "\r\n+CGDCONT: (1-16),\"IP\",,,(0,1),(0,1)\r\n+CGDCONT: (1-16),\"IPV6\",,,(0,1),(0,1)\r\n+CGDCONT: (1-16),\"IPV4V6\",,,(0,1),(0,1)\r\n\r\nOK\r\n"
            }
            // power state and radio functionality level
            b"AT+CFUN?" => "\r\n+CFUN: 1\r\n\r\nOK\r\n",
            // Verify pin with empty payload
            // The response is unlocked sim
            // Reset retry counter
            // PIN1 status
            // status of PUK2, and how many attempts are left to unblock PIN2
            b"AT+CSIM=10,\"0020000100\""
            | b"AT+CSIM=10,\"002C000100\""
            | b"AT+CSIM=10,\"0020008100\""
            | b"AT+CSIM=10,\"002C008100\"" => "\r\n+CSIM: 4,\"63C3\"\r\n\r\nOK\r\n",
            // Restricted SIM Access (CRSM) to read your SIM card's unique ICCID
            // 144,0: The SIM status words SW1 and SW2 (144 is decimal for 0x90, and 0 is 0x00). 0x9000 is the smart card code for Command Successful.
            // "98680001000000000010": A 20-character hex string representing 10 raw SIM bytes.
            b"AT+CRSM=176,12258,0,0,10" => {
                "\r\n+CRSM: 144,0,\"98680001000000000010\"\r\n\r\nOK\r\n"
            }
            // SIM IMSI
            // 310 (First 3 digits): MCC (Mobile Country Code - e.g., 310 is USA).
            // 260 (Next 2-3 digits): MNC (Mobile Network Code - e.g., 260 is T-Mobile).
            // 123456789 (Remaining digits): MSIN (Your individual subscriber ID).
            b"AT+CIMI" => "\r\n310260123456789\r\n\r\nOK\r\n",
            // Administrative Data file (EF_AD)
            // 144,0: SW1 and SW2 status words (0x9000 = Success).
            // "00000003": 4 bytes of raw SIM administrative data:
            //      00: Normal operation mode.
            //      0000: Additional operational settings.
            //      03: MNC Length = 3 digits.
            b"AT+CRSM=176,28589,0,0,4" => "\r\n+CRSM: 144,0,\"00000003\"\r\n\r\nOK\r\n",
            // Service Provider Name
            b"AT+CRSM=176,28486,0,0,17" => {
                "\r\n+CRSM: 144,0,\"004D6F636B204D6F62696C65FFFFFFFFFF\"\r\n\r\nOK\r\n"
            }
            // Emergency Call Codes file (EF_ECC)
            b"AT+CRSM=176,28599,0,0,15" => "\r\n+CRSM: 144,0,\"11F2FF91F1FF99F9FF\"\r\n\r\nOK\r\n",
            // Other
            b"AT+GCAP" => "\r\n+GCAP: +CGSM\r\nOK\r\n",
            // Select Preferred PLMN (Public Land Mobile Network) Selector List
            b"AT+CPLS=0" => "\r\nOK\r\n",
            // format for reading Preferred PLMN (Public Land Mobile Network) entries
            b"AT+CPOL=,2" => "\r\nOK\r\n",
            b"AT+CPOL?" => "\r\n+CPOL: 1,2,\"310260\",1,0,0,1\r\n\r\nOK\r\n",
            // PLMN Selector with Access Technology
            b"AT+CRSM=176,28478,0,0,0" => "\r\n+CRSM: 144,0,\"1302064000FFFFFF0000\"\r\n\r\nOK\r\n",
            // Group Identifier Level 2
            // File not found
            b"AT+CRSM=176,28479,0,0,0" => "\r\n+CRSM: 106,130,\"\"\r\n\r\nOK\r\n",
            // Subscriber number
            b"AT+CNUM" => "\r\n+CNUM: \"My Number\",\"+1234567890\",145\r\n\r\nOK\r\n",
            // Facility Lock Test Command, SC pin mode
            b"AT+CLCK=?" => {
                "\r\n+CLCK: (\"SC\",\"AO\",\"OI\",\"OX\",\"AI\",\"IR\",\"AB\",\"AG\",\"AC\",\"FD\")\r\n\r\nOK\r\n"
            }
            b"AT+CLCK=\"SC\",2" | b"AT+CLCK=\"FD\",2" => "\r\n+CLCK: 0\r\n\r\nOK\r\n",
            // EPS / LTE Mode Selection
            // 2: Data Centric (Standard for cellular modems/data cards
            b"AT+CEMODE?" => "\r\n+CEMODE: 2\r\n\r\nOK\r\n",
            // Read Defined PDP Contexts
            // No APN
            b"AT+CGDCONT?" => {
                "\r\n+CGDCONT: 1,\"IPV4V6\",\"internet\",\"0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0\",0,0,0,0\r\n\r\nOK\r\n"
            }
            // Unstructured Supplementary Service Data (USSD)
            // (0-2): Supports disabling USSD (0), enabling USSD (1), and canceling an active USSD session (2).
            b"AT+CUSD=?" => "\r\n+CUSD: (0-2)\r\n\r\nOK\r\n",
            // New Message Indications Test Command.
            b"AT+CNMI=?" => "\r\n+CNMI: (0-2),(0-3),(0-3),(0-2),(0,1)\r\n\r\nOK\r\n",
            // Preferred Message Storage Test Command
            // "SM": SIM card storage.
            // "ME": Modem equipment internal storage.
            b"AT+CPMS=?" => {
                "\r\n+CPMS: (\"SM\",\"ME\"),(\"SM\",\"ME\"),(\"SM\",\"ME\")\r\n\r\nOK\r\n"
            }
            // Current Preferred Message Storage Status.
            b"AT+CPMS?" => "\r\n+CPMS: \"SM\",0,30,\"SM\",0,30,\"SM\",0,30\r\n\r\nOK\r\n",
            // Automatic Time Zone Update
            b"AT+CTZU=1" => "\r\nOK\r\n",
            // TODO update time
            b"AT+CCLK?" => "\r\n+CCLK: \"26/08/03,14:30:27+08\"\r\n\r\nOK\r\n",
            // Signal quality test command
            b"AT+CESQ=?" => {
                "\r\n+CESQ: (0-63,99),(0-7,99),(0-91,99),(0-92,99),(0-34,99),(0-97,99)\r\n\r\nOK\r\n"
            }
            // Cell Broadcast Message Types Test Command.
            b"AT+CSCB=?" => "\r\n+CSCB: (0,1)\r\n\r\nOK\r\n",
            // Hook Control (Hang Up).
            b"ATH" => "\r\nOK\r\n",
            // Reset Modem to Saved Profile
            b"ATZ" => "\r\nOK\r\n",
            // List current calls
            b"AT+CLCC=?" | b"AT+CLCC" => "\r\nOK\r\n",
            // DTE-DCE Local Flow Control Test Command.
            // 0	None	No flow control enabled
            // 1	Software	XON/XOFF in-band flow control
            // 2	Hardware	RTS/CTS out-of-band flow control (Standard for cellular modems)
            b"AT+IFC=?" => "\r\n+IFC: (0-2),(0-2)\r\n\r\nOK\r\n",
            b"AT+IFC=2,2" => "\r\nOK\r\n",
            // Indicator Control Test Command
            // "battchg"	0-5	Battery charge level (0 = empty, 5 = full).
            // "signal"	0-5	Signal strength indicator level (0 = no signal, 5 = maximum).
            // "service"	0,1	Network service status (0 = no service, 1 = registered/connected).
            // "sound"	0,1	Sound / alert speaker status.
            // "message"	0,1	Message waiting indicator (0 = none, 1 = unread SMS exists).
            // "call"	0,1	Call in progress status (0 = idle, 1 = active call).
            // "roam"	0,1	Roaming status (0 = home network, 1 = roaming).
            // "smsfull"	0,1	SMS memory full warning (0 = memory available, 1 = full).
            b"AT+CIND=?" => {
                "\r\n+CIND: (\"battchg\",(0-5)),(\"signal\",(0-5)),(\"service\",(0,1)),(\"sound\",(0,1)),(\"message\",(0,1)),(\"call\",(0,1)),(\"roam\",(0,1)),(\"smsfull\",(0,1))\r\n\r\nOK\r\n"
            }
            b"AT+CIND?" => "\r\n+CIND: 5,5,1,0,0,0,0,0\r\n\r\nOK\r\n",
            // Mobile Equipment Event Reporting Test Command.
            // 1	mode	(0-3)	How event notifications are forwarded to the host (3 = forward immediately).
            // 2	keyp	(0-1)	Keypad event reporting (0 = disable, 1 = enable).
            // 3	disp	(0)	Display event reporting (0 = disable).
            // 4	ind	(0-2)	Indicator changes (1 = report +CIEV events if mode permits, 2 = all events).
            // 5	bfr	(0-1)	Buffer clear setting (0 = flush buffer on enable, 1 = clear buffer).
            b"AT+CMER=?" => "\r\n+CMER: (0-3),(0-1),(0),(0-2),(0-1)\r\n\r\nOK\r\n",
            b"AT+CMER=3,0,0,1,0" | b"AT+CMER=3,0,0,1" => "\r\nOK\r\n",
            // Packet Domain Event Reporting Test Command.
            b"AT+CGEREP=?" => "\r\n+CGEREP: (0-2),(0-1)\r\n\r\nOK\r\n",
            // Current Circuit-Switched (CS) Network Registration Status.
            b"AT+CGEREP=2" | b"AT+CREG=2" | b"AT+CGREG=2" | b"AT+CEREG=2" => "\r\nOK\r\n",
            // Home data net
            b"AT+CREG?" => "\r\n+CREG: 2,1,\"1A2B\",\"0003C401\"\r\n\r\nOK\r\n",
            b"AT+CGREG?" => "\r\n+CGREG: 2,1,\"1A2B\",\"0003C401\"\r\n\r\nOK\r\n",
            b"AT+CEREG?" => "\r\n+CEREG: 2,1,\"1A2B\",\"0003C401\",7\r\n\r\nOK\r\n",
            // TAC (1A2B), 36-bit NR Cell ID (000003C401)
            b"AT+C5GREG?" => "\r\n+C5GREG: 2,1,\"1A2B\",\"000003C401\",11\r\n\r\nOK\r\n",
            // Read Dynamic PDP Context Parameters for CID 1 (Context ID 1).
            // Single Stack IPv4 Connection
            b"AT+CGCONTRDP=1" => {
                "\r\n+CGCONTRDP: 1,5,\"internet\",\"10.123.45.67.255.255.255.0\",\"10.123.45.1\",\"8.8.8.8\",\"8.8.4.4\"\r\n\r\nOK\r\n"
            }
            // Unstructured supplementary data
            b"AT+CUSD=1" => "\r\nOK\r\n",
            // Message Format Test Command.
            b"AT+CMGF=?" => "\r\n+CMGF: (0,1)\r\n\r\nOK\r\n",
            b"AT+CMGF=0" => "\r\nOK\r\n",
            // Sms storage opt
            b"AT+CPMS=\"SM\",\"SM\",\"SM\"" => "\r\n+CPMS: 0,30,0,30,0,30\r\n\r\nOK\r\n",
            b"AT+CPMS=\"SM\"" => "\r\n+CPMS: 0,30,0,30,0,30\r\n\r\nOK\r\n",
            b"AT+CPMS=\"ME\"" => "\r\n+CPMS: 0,100,0,100,0,100\r\n\r\nOK\r\n",
            // set the operator reporting format to numeric PLMN code.
            b"AT+COPS=3,2" => {
                cops_num = true;

                "\r\nOK\r\n"
            }
            b"AT+COPS=3,0" => {
                cops_num = false;

                "\r\nOK\r\n"
            }
            b"AT+COPS?" => {
                if cops_num {
                    "\r\n+COPS: 0,2,\"310260\",7\r\n\r\nOK\r\n"
                } else {
                    "\r\n+COPS: 0,0,\"T-Mobile\",7\r\n\r\nOK\r\n"
                }
            }
            // Terminal equipment
            b"AT+CNMI=2,1,2,1,0" => "\r\nOK\r\n",
            // List sms messages
            b"AT+CMGL=4" => "\r\nOK\r\n",
            // Cell Broadcast Message Types.
            b"AT+CSCB?" => "\r\n+CSCB: 0,\"\",\"\"\r\n\r\nOK\r\n",
            // Enable Calling Line Identification Presentation
            b"AT+CLIP=1" => "\r\nOK\r\n",
            // Enable Extended Cellular Result Codes.
            b"AT+CRC=1" => "\r\nOK\r\n",
            // Enable Call Waiting Notifications.
            b"AT+CCWA=1" => "\r\nOK\r\n",
            unhandled => {
                eprintln!("unhandled cmd {}", unhandled.escape_ascii());

                // Not supported
                if error_codes {
                    "\r\n+CME ERROR: 4\r\n"
                } else {
                    "\r\nERROR\r\n"
                }
            }
        };

        let writer = reader.get_mut();
        if echo_mode {
            writer.write_all(cmd).unwrap();
            writer.write_all(b"\r\n").unwrap();
        }
        writer.write_all(response.as_bytes()).unwrap();

        println!("<- {:?}", response.trim());

        buf.clear();
    }
}
