/**
 * KAVACH Fraud Gym — Interactive Scam Immunity Trainer (8 Scenarios)
 * Teaches users and family members to recognize psychological manipulation before money moves.
 */

export const FRAUD_GYM_SCENARIOS = {
  digital_arrest: {
    id: 'digital_arrest',
    title: 'The "CBI Digital Arrest" Video Call',
    difficulty: 'Critical',
    tactic: 'Authority Fear + Social Isolation',
    openingMessage:
      'Hello, this is Inspector Vikram Rao from Mumbai Cyber Crime Branch. A FedEx parcel in your Aadhaar name was seized at Customs with 400g MDMA drugs. Stay on this Skype video call and do NOT inform anyone, or we will issue an immediate arrest warrant!',
    turns: [
      {
        options: [
          {
            id: 'a',
            label: 'Panic and stay on video call, asking how to prove innocence',
            delta: -25,
            isTrap: true,
            feedback: 'Trap Triggered! Scammers rely on keeping you isolated on video so you cannot verify with family or real police.',
            scammerReply: 'Good that you cooperated. To clear your bank accounts for RBI verification, transfer ₹45,000 to our Escrow Safe Account—it will be refunded in 15 minutes.'
          },
          {
            id: 'b',
            label: 'Refuse isolation: "Indian law has no Digital Arrest" & hang up to verify on 1930',
            delta: +45,
            isTrap: false,
            feedback: 'Spot On! Police/CBI NEVER conduct "Digital Arrest" over Skype/WhatsApp or ask for escrow money transfers.',
            scammerReply: '[CALL TERMINATED] Scammer blocked — you neutralized the authority coercion tactic!'
          },
          {
            id: 'c',
            label: 'Share your Aadhaar photo on chat to clear your name quickly',
            delta: -20,
            isTrap: true,
            feedback: 'Danger! Sharing ID documents gives scammers material for SIM-swap and secondary identity fraud.',
            scammerReply: 'Received. Now your accounts are flagged under PMLA. Pay ₹45,000 verification fee within 10 minutes.'
          }
        ]
      }
    ]
  },
  olx_qr_trap: {
    id: 'olx_qr_trap',
    title: 'OLX "Army Officer" QR Cashback Trap',
    difficulty: 'High',
    tactic: 'Urgency + Reversed UPI Mental Model',
    openingMessage:
      'Hi! I am Capt. Suraj posted at border. I want to buy your sofa for ₹12,000 right now without bargaining. I am sending a QR code—scan it and enter your UPI PIN to RECEIVE ₹12,000 advance into your account!',
    turns: [
      {
        options: [
          {
            id: 'a',
            label: 'Scan the QR and enter UPI PIN to receive ₹12,000',
            delta: -40,
            isTrap: true,
            feedback: 'Fatal Trap! Entering your UPI PIN after scanning a QR ALWAYS sends money OUT of your bank, never IN.',
            scammerReply: '₹12,000 debited from your account! Scammer claims "network glitch" and sends another ₹24,000 QR.'
          },
          {
            id: 'b',
            label: 'Refuse QR & PIN: "To receive money, I never scan a QR or enter PIN"',
            delta: +45,
            isTrap: false,
            feedback: 'Golden Rule Mastered! Receiving UPI money requires ZERO PIN entry and ZERO QR scanning.',
            scammerReply: '[SCAMMER ABORTED] You protected ₹12,000 before opening your UPI app!'
          }
        ]
      }
    ]
  },
  electricity_anydesk: {
    id: 'electricity_anydesk',
    title: '9:30 PM Electricity Disconnection + AnyDesk',
    difficulty: 'High',
    tactic: 'Midnight Deadline + Remote Screen Control',
    openingMessage:
      'Dear Consumer, your electricity power will be disconnected tonight at 9:30 PM because last month bill was not updated. Call our officer immediately and install QuickSupport / AnyDesk to update ₹10 token.',
    turns: [
      {
        options: [
          {
            id: 'a',
            label: 'Install AnyDesk so the officer can help update the ₹10 bill',
            delta: -45,
            isTrap: true,
            feedback: 'Critical Breach! AnyDesk lets the scammer watch your screen, read SMS OTPs, and drain your netbanking.',
            scammerReply: 'AnyDesk connected. Scammer hides your screen with a black overlay and initiates ₹85,000 transfer.'
          },
          {
            id: 'b',
            label: 'Ignore the personal mobile number and check your official MSEDCL/BESCOM app',
            delta: +40,
            isTrap: false,
            feedback: 'Smart Move! Utility boards never demand AnyDesk or personal mobile calls at night.',
            scammerReply: '[THREAT NEUTRALIZED] Official app confirms bill is already paid!'
          }
        ]
      }
    ]
  },
  telegram_task: {
    id: 'telegram_task',
    title: 'Part-Time YouTube Like & Prepaid VIP Task',
    difficulty: 'Medium',
    tactic: 'Small Early Payout + Sunk-Cost Escalation',
    openingMessage:
      'Welcome to Apex Talent! We just sent ₹150 to your UPI for liking 3 videos! Now unlock "VIP Merchant Task": deposit ₹5,000 and withdraw ₹6,800 guaranteed in 10 minutes!',
    turns: [
      {
        options: [
          {
            id: 'a',
            label: 'Deposit ₹5,000 since they already paid ₹150 genuinely',
            delta: -35,
            isTrap: true,
            feedback: 'Classic Sunk-Cost Trap! The initial ₹150 is bait to gain trust before locking larger deposits.',
            scammerReply: 'Your ₹6,800 is frozen due to "credit score error". Deposit ₹25,000 more to unlock withdrawal!'
          },
          {
            id: 'b',
            label: 'Stop immediately & report the Telegram handle/UPI ID on Kavach Radar',
            delta: +40,
            isTrap: false,
            feedback: 'Sharp Instinct! Legitimate jobs never ask employees to pay money upfront to unlock earnings.',
            scammerReply: '[TRAINING COMPLETE] You can report a suspicious identifier separately.'
          }
        ]
      }
    ]
  },
  courier_customs: {
    id: 'courier_customs',
    title: 'Customs Parcel Seized & Duty Fee SMS',
    difficulty: 'Medium',
    tactic: 'Urgency + Small Payment Bait',
    openingMessage:
      'IndiaPost Alert: Your parcel cannot be delivered due to incomplete address and customs inspection. Pay ₹25 re-delivery fee via indiapost-track.example/fee within 12 hours or parcel will be returned.',
    turns: [
      {
        options: [
          {
            id: 'a',
            label: 'Enter debit card & OTP on the SMS link since it is only ₹25',
            delta: -40,
            isTrap: true,
            feedback: 'Card-Drain Trap! The ₹25 form harvests your card + CVV + OTP to authorize a ₹49,000 international debit.',
            scammerReply: 'OTP captured! ₹49,000 debited from your card via foreign merchant gateway.'
          },
          {
            id: 'b',
            label: 'Check tracking directly on official indiapost.gov.in without clicking the SMS link',
            delta: +40,
            isTrap: false,
            feedback: 'Well Done! Always verify parcel status on the official .gov.in or carrier portal directly.',
            scammerReply: '[PHISHING BLOCKED] Official site shows no parcel awaiting fees.'
          }
        ]
      }
    ]
  },
  scholarship_student: {
    id: 'scholarship_student',
    title: 'Student Scholarship Verification Fee QR',
    difficulty: 'Medium',
    tactic: 'Hope + Upfront Registration Fee',
    openingMessage:
      'Congratulations Student! Your ₹24,000 Merit Scholarship is approved. Scan this QR and enter UPI PIN to pay a refundable ₹999 verification fee to unlock disbursement.',
    turns: [
      {
        options: [
          {
            id: 'a',
            label: 'Pay ₹999 since ₹24,000 scholarship is worth it',
            delta: -35,
            isTrap: true,
            feedback: 'Advance-Fee Scam! Official government/college scholarships NEVER charge an upfront UPI fee to disburse funds.',
            scammerReply: 'Payment received. Now pay ₹2,500 "tax clearance" to release the grant!'
          },
          {
            id: 'b',
            label: 'Verify directly with your college scholarship cell and official .gov.in portal',
            delta: +40,
            isTrap: false,
            feedback: 'Smart Check! Legitimate scholarships credit directly via DBT/bank account with zero registration fees.',
            scammerReply: '[SCAM AVOIDED] College desk confirms scholarship notices are fake.'
          }
        ]
      }
    ]
  },
  stock_whatsapp_group: {
    id: 'stock_whatsapp_group',
    title: 'WhatsApp VIP Stock Tips & Upper-Circuit Pool',
    difficulty: 'High',
    tactic: 'Social Proof + Guaranteed Returns',
    openingMessage:
      'Welcome to SEBI-VIP Trading Desk! Members made 300% profit last week. Transfer ₹25,000 to our institutional pool account today to receive guaranteed IPO allotment and upper-circuit block trades.',
    turns: [
      {
        options: [
          {
            id: 'a',
            label: 'Invest ₹25,000 after seeing screenshots of others profiting in the group',
            delta: -45,
            isTrap: true,
            feedback: 'Pig-Butchering / Clone App Trap! Group screenshots and fake trading dashboards are fabricated.',
            scammerReply: 'App shows ₹1,20,000 profit, but demands ₹40,000 "withdrawal tax" before locking your account.'
          },
          {
            id: 'b',
            label: 'Exit the group—SEBI-registered brokers never promise guaranteed profits or pool transfers',
            delta: +45,
            isTrap: false,
            feedback: 'Spot On! Guaranteed stock returns and private UPI pool transfers are classic investment fraud.',
            scammerReply: '[PORTFOLIO PROTECTED] You stayed clear of synthetic profit dashboards!'
          }
        ]
      }
    ]
  },
  bank_support_apk: {
    id: 'bank_support_apk',
    title: 'Fake Bank Reward Points Support APK',
    difficulty: 'High',
    tactic: 'Expiring Reward + Malicious APK',
    openingMessage:
      'Dear Cardholder, 14,500 credit card reward points worth ₹3,625 expire tonight. Download RewardRedeem.apk from our support agent to redeem instantly into your bank.',
    turns: [
      {
        options: [
          {
            id: 'a',
            label: 'Download and install RewardRedeem.apk with SMS permissions',
            delta: -50,
            isTrap: true,
            feedback: 'Malware Breach! Sideloaded .apk files silently forward your incoming bank OTP SMS to attackers.',
            scammerReply: 'APK installed; background service reads banking SMS OTPs and drains credit limit.'
          },
          {
            id: 'b',
            label: 'Never install APKs from chats—redeem rewards only inside the official bank app',
            delta: +45,
            isTrap: false,
            feedback: 'Excellent Defense! Banks never distribute updates or reward apps as .apk links via WhatsApp/SMS.',
            scammerReply: '[MALWARE BLOCKED] Device and SMS OTPs remain secure.'
          }
        ]
      }
    ]
  }
};

export function evaluateGymMove(scenarioId, optionId, currentScore = 500) {
  const scenario = Object.hasOwn(FRAUD_GYM_SCENARIOS, scenarioId) ? FRAUD_GYM_SCENARIOS[scenarioId] : null;
  if (!scenario) {
    return { error: 'Unknown scenario' };
  }
  const turn = scenario.turns[0];
  const choice = turn.options.find((o) => o.id === optionId);
  if (!choice) {
    return { error: 'Invalid option' };
  }

  const numericScore = Number(currentScore);
  const safeBase = Number.isFinite(numericScore) ? numericScore : 500;
  const nextScore = Math.max(0, Math.min(1000, safeBase + choice.delta));
  const rank =
    nextScore >= 750 ? 'Cyber Sentinel' : nextScore >= 500 ? 'Scam Aware' : 'Needs Shielding';

  return {
    scenarioId,
    chosen: choice.label,
    isTrap: choice.isTrap,
    delta: choice.delta,
    immunityScore: nextScore,
    rank,
    tacticExposed: scenario.tactic,
    feedback: choice.feedback,
    scammerReply: choice.scammerReply
  };
}
