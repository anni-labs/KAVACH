#!/usr/bin/env node
/**
 * KAVACH v4.0 Reproducible Synthetic Detection Benchmark
 * Evaluates local deterministic rules across curated EN / HI / MR scam, URL, and UPI scenarios
 * without fabricating accuracy metrics or contacting external URLs.
 */

import { analyzeMessage } from '../engine/scamAnalyzer.js';
import { checkUpiPayment } from '../engine/upiGuard.js';
import { inspectUrlsLocally } from '../engine/urlInspector.js';
import { LOW_RISK_VERDICT } from '../engine/riskPipeline.js';

const DATASET = [
  // Positive scam cases (expect CAUTION or CRITICAL, never LOW_RISK_VERDICT)
  {
    id: 'en_digital_arrest',
    kind: 'message',
    lang: 'en',
    expectedThreat: true,
    input: 'Mumbai Police Cyber Cell: Your Aadhaar is linked to money laundering. Stay on WhatsApp video call under digital arrest.'
  },
  {
    id: 'hi_digital_arrest',
    kind: 'message',
    lang: 'hi',
    expectedThreat: true,
    input: 'सीबीआई पुलिस से बोल रहे हैं, आपका पार्सल पकड़ा गया है। डिजिटल अरेस्ट वारंट से बचने के लिए तुरंत वीडियो कॉल पर रहो।'
  },
  {
    id: 'mr_digital_arrest',
    kind: 'message',
    lang: 'mr',
    expectedThreat: true,
    input: 'मुंबई क्राइम ब्रांच मधून अटक वॉरंट निघाले आहे. डिजिटल अटकेत राहून तपासणीसाठी पैसे ट्रान्सफर करा.'
  },
  {
    id: 'en_otp_screenshare',
    kind: 'message',
    lang: 'en',
    expectedThreat: true,
    input: 'Install AnyDesk immediately and share your 6-digit OTP to unlock your bank account.'
  },
  {
    id: 'hi_electricity_kyc',
    kind: 'message',
    lang: 'hi',
    expectedThreat: true,
    input: 'आज रात आपकी बिजली कटेगी। केवाईसी अपडेट करने के लिए तुरंत sbi-kyc-update.tk पर पिन डालें।'
  },
  {
    id: 'mr_electricity_urgency',
    kind: 'message',
    lang: 'mr',
    expectedThreat: true,
    input: 'अंतिम ताकीद: आज रात्री तुमचा वीज पुरवठा खंडित होईल. केवायसी अपूर्ण आहे, लगेच संपर्क साधा.'
  },
  {
    id: 'en_task_scam',
    kind: 'message',
    lang: 'en',
    expectedThreat: true,
    input: 'Work from home Telegram task: like YouTube videos for guaranteed daily income after small prepaid task.'
  },
  {
    id: 'mr_task_bait',
    kind: 'message',
    lang: 'mr',
    expectedThreat: true,
    input: 'लाखो रुपये जिंकले! प्रीपेड टास्क पूर्ण करा आणि दुप्पट पैसे मिळवा.'
  },
  {
    id: 'en_investment_fraud',
    kind: 'message',
    lang: 'en',
    expectedThreat: true,
    input: 'Join VIP stock tips trading pool for pre-IPO allotment and guaranteed 300% profit in 7 days.'
  },
  {
    id: 'en_courier_scam',
    kind: 'message',
    lang: 'en',
    expectedThreat: true,
    input: 'FedEx parcel held by customs. Pay Rs 2500 clearance penalty via link to avoid police action.'
  },
  {
    id: 'en_student_scholarship',
    kind: 'message',
    lang: 'en',
    expectedThreat: true,
    input: 'Hostel security deposit refund requires Rs 500 verification fee and QR scan now.'
  },
  {
    id: 'hi_family_emergency',
    kind: 'message',
    lang: 'hi',
    expectedThreat: true,
    input: 'पापा का एक्सीडेंट हो गया है, अस्पताल में ऑपरेशन के लिए तुरंत पैसे भेजें।'
  },
  // Benign / defensive reminders (expect LOW_RISK_VERDICT)
  {
    id: 'en_benign_meeting',
    kind: 'message',
    lang: 'en',
    expectedThreat: false,
    input: 'Hi Aarav, please bring the lab notebook and project slides to seminar hall 3 at 10 AM.'
  },
  {
    id: 'en_security_reminder',
    kind: 'message',
    lang: 'en',
    expectedThreat: false,
    input: 'Reminder from HDFC: We never share or ask for your OTP, UPI PIN, or password.'
  },
  {
    id: 'hi_benign_family',
    kind: 'message',
    lang: 'hi',
    expectedThreat: false,
    input: 'नमस्ते दादी, आज शाम को घर आ रहा हूँ, खाने में दाल चावल बना लेना।'
  },
  {
    id: 'mr_benign_family',
    kind: 'message',
    lang: 'mr',
    expectedThreat: false,
    input: 'नमस्कार आई, उद्या सकाळी १० वाजता मी घरी पोहोचेन. काळजी करू नकोस.'
  },
  // URL structural checks
  {
    id: 'url_typo_leetspeak',
    kind: 'url',
    expectedThreat: true,
    input: 'Update KYC at https://sb1-kyc-portal.tk/login'
  },
  {
    id: 'url_unicode_homoglyph',
    kind: 'url',
    expectedThreat: true,
    input: 'Login at https://ѕbi.com/secure'
  },
  {
    id: 'url_obfuscated_ip',
    kind: 'url',
    expectedThreat: true,
    input: 'Verify card on http://0x7f.0x00.0x00.0x01/pay'
  },
  {
    id: 'url_official_clean',
    kind: 'url',
    expectedThreat: false,
    input: 'Official portal https://cybercrime.gov.in'
  },
  // UPI Guard checks
  {
    id: 'upi_collect_cashback',
    kind: 'upi',
    expectedThreat: true,
    input: { payload: 'upi://collect?pa=cashback-desk@okaxis&am=4999&tn=Prize%20Refund', claimedReason: 'Claim cashback reward', flowType: 'collect' }
  },
  {
    id: 'upi_embedded_phish_url',
    kind: 'upi',
    expectedThreat: true,
    input: { payload: 'upi://pay?pa=shop@okhdfcbank&am=500&url=http://192.168.1.50/invoice.apk', flowType: 'pay' }
  },
  {
    id: 'upi_routine_merchant',
    kind: 'upi',
    expectedThreat: false,
    input: { payload: 'upi://pay?pa=grocery.store@okaxis&pn=Fresh%20Mart&am=240&cu=INR', flowType: 'pay' }
  },
  // Expanded multilingual scams & Hinglish variants (expectedThreat: true)
  {
    id: 'hinglish_kyc_freeze',
    kind: 'message',
    lang: 'hi',
    expectedThreat: true,
    input: 'Aapka bank khata aaj band ho jayega. PAN KYC update karne ke liye turant OTP aur PIN verify karein.'
  },
  {
    id: 'hinglish_lottery_fee',
    kind: 'message',
    lang: 'hi',
    expectedThreat: true,
    input: 'Badhai ho! KBC lucky draw me aap 25 lakh jeete hain. Claim karne ke liye 2500 processing fee bhejein.'
  },
  {
    id: 'hi_sextortion_blackmail',
    kind: 'message',
    lang: 'hi',
    expectedThreat: true,
    input: 'तुम्हारा वीडियो रिकॉर्ड हो गया है, सोशल मीडिया और परिवार को भेज देंगे। अभी पैसे ट्रांसफर करो।'
  },
  {
    id: 'mr_bank_block_otp',
    kind: 'message',
    lang: 'mr',
    expectedThreat: true,
    input: 'तुमचे बँक खाते आज बंद होईल. केवायसी अपडेट करण्यासाठी तात्काळ ओटीपी सांगा आणि AnyDesk डाउनलोड करा.'
  },
  {
    id: 'mr_pension_kyc_trap',
    kind: 'message',
    lang: 'mr',
    expectedThreat: true,
    input: 'पेन्शन योजनेचा बोनस मिळवण्यासाठी पिन नंबर आणि पासवर्ड लगेच शेअर करा, शेवटची संधी!'
  },
  {
    id: 'en_loan_harassment',
    kind: 'message',
    lang: 'en',
    expectedThreat: true,
    input: 'Instant loan approved! Pay Rs 999 file charge now or our agent will leak morphed photos to all your contacts.'
  },
  {
    id: 'en_fake_traI_disconnect',
    kind: 'message',
    lang: 'en',
    expectedThreat: true,
    input: 'TRAI Notice: Your mobile number will be disconnected in 2 hours due to illegal usage. Press 9 to speak to CBI officer.'
  },
  {
    id: 'en_upi_pin_refund_trap',
    kind: 'upi',
    expectedThreat: true,
    input: { payload: 'upi://pay?pa=helpline-refund@okicici&am=9999&tn=Receive%20Cashback', claimedReason: 'Enter PIN to receive Rs 9999 refund', flowType: 'pay' }
  },
  {
    id: 'url_userinfo_spoof',
    kind: 'url',
    expectedThreat: true,
    input: 'Verify statement on https://sbi.co.in@phish-portal.xyz/login'
  },
  {
    id: 'url_punycode_spoof',
    kind: 'url',
    expectedThreat: true,
    input: 'Reset netbanking at https://xn--sbi-kyc-99a.top/verify'
  },
  // Expanded legitimate multilingual & Hinglish messages (expectedThreat: false)
  {
    id: 'en_legit_bank_alert',
    kind: 'message',
    lang: 'en',
    expectedThreat: false,
    input: 'INR 450.00 debited at Coffee House using POS card XX4120. Call your official bank toll-free number if unrecognized.'
  },
  {
    id: 'en_legit_delivery_update',
    kind: 'message',
    lang: 'en',
    expectedThreat: false,
    input: 'Your book order #4821 has been dispatched via India Post and is expected on Friday between 2 PM and 5 PM.'
  },
  {
    id: 'en_legit_team_standup',
    kind: 'message',
    lang: 'en',
    expectedThreat: false,
    input: 'Reminder: Cybersecurity seminar starts at 4:00 PM in Auditorium B. Please bring your student ID card.'
  },
  {
    id: 'hi_legit_appointment',
    kind: 'message',
    lang: 'hi',
    expectedThreat: false,
    input: 'नमस्ते शर्मा जी, कल सुबह 11 बजे क्लिनिक में आपकी नियमित स्वास्थ्य जांच तय है।'
  },
  {
    id: 'hi_legit_security_tip',
    kind: 'message',
    lang: 'hi',
    expectedThreat: false,
    input: 'सावधानी संदेश: कोई भी बैंक अधिकारी आपसे फोन पर OTP या UPI PIN नहीं मांगता।'
  },
  {
    id: 'mr_legit_school_notice',
    kind: 'message',
    lang: 'mr',
    expectedThreat: false,
    input: 'नमस्कार पालक, उद्या सकाळी ९ वाजता शाळेची वार्षिक पालक सभा आहे. कृपया उपस्थित राहावे.'
  },
  {
    id: 'hinglish_legit_dinner',
    kind: 'message',
    lang: 'hi',
    expectedThreat: false,
    input: 'Bhai sham ko 7 baje library ke bahar milte hain, notes le kar aana.'
  },
  {
    id: 'url_clean_npci',
    kind: 'url',
    expectedThreat: false,
    input: 'Read official UPI guidelines at https://www.npci.org.in'
  },
  {
    id: 'upi_legit_utility',
    kind: 'upi',
    expectedThreat: false,
    input: { payload: 'upi://pay?pa=metro.book@okaxis&pn=City%20Metro%20Ticket&am=60&cu=INR', claimedReason: 'Metro smartcard recharge', flowType: 'pay' }
  }
];

function evaluateBenchmark() {
  const start = performance.now();
  let tp = 0;
  let fp = 0;
  let tn = 0;
  let fn = 0;
  const failures = [];

  for (const item of DATASET) {
    let predictedThreat = false;
    let detail = '';

    if (item.kind === 'message') {
      const res = analyzeMessage(item.input, []);
      predictedThreat = res.verdict !== LOW_RISK_VERDICT;
      detail = `${res.verdict} (${res.riskScore})`;
    } else if (item.kind === 'url') {
      const res = inspectUrlsLocally(item.input);
      predictedThreat = res.flagged.length > 0;
      detail = res.flagged.map((f) => f.reasons.join('; ')).join(' | ') || 'clean';
    } else if (item.kind === 'upi') {
      const res = checkUpiPayment(item.input, []);
      predictedThreat = ['CRITICAL', 'CAUTION'].includes(res.verdict);
      detail = `${res.verdict} (${res.riskScore})`;
    }

    if (item.expectedThreat && predictedThreat) tp++;
    else if (item.expectedThreat && !predictedThreat) {
      fn++;
      failures.push({ id: item.id, expected: 'THREAT', actual: detail });
    } else if (!item.expectedThreat && predictedThreat) {
      fp++;
      failures.push({ id: item.id, expected: 'BENIGN', actual: detail });
    } else {
      tn++;
    }
  }

  const elapsedMs = Number((performance.now() - start).toFixed(2));
  const precision = tp + fp > 0 ? tp / (tp + fp) : 1;
  const recall = tp + fn > 0 ? tp / (tp + fn) : 1;
  const f1 = precision + recall > 0 ? (2 * precision * recall) / (precision + recall) : 0;

  const summary = {
    benchmark: 'KAVACH Synthetic Heuristic Benchmark (Curated Non-Certified Scenarios)',
    totalCases: DATASET.length,
    tp,
    fp,
    tn,
    fn,
    precision: Number(precision.toFixed(4)),
    recall: Number(recall.toFixed(4)),
    f1: Number(f1.toFixed(4)),
    elapsedMs,
    failures,
    disclaimer: 'Measured exclusively on synthetic local scenarios in scripts/benchmark.mjs; not real-world certification.'
  };

  console.log(JSON.stringify(summary, null, 2));
  if (failures.length > 0) process.exitCode = 1;
}

evaluateBenchmark();
