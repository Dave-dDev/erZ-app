import os
import pickle
import requests
from google_auth_oauthlib.flow import InstalledAppFlow
from google.auth.transport.requests import Request
from googleapiclient.discovery import build

# If modifying these scopes, delete the file token.pickle.
SCOPES = ['https://www.googleapis.com/auth/gmail.modify']
API_SIMULATE_URL = "http://localhost:8000/webhooks/simulate"

def get_gmail_service():
    creds = None
    # token.pickle stores the user's access and refresh tokens
    if os.path.exists('token.pickle'):
        with open('token.pickle', 'rb') as token:
            creds = pickle.load(token)
            
    # If there are no (valid) credentials available, let the user log in.
    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        else:
            if not os.path.exists('credentials.json'):
                print("==========================================================")
                print("ERROR: 'credentials.json' not found!")
                print("Please download your OAuth client credentials from Google")
                print("Cloud Console and place it as 'credentials.json' in this")
                print("directory before running.")
                print("==========================================================")
                return None
            flow = InstalledAppFlow.from_client_secrets_file('credentials.json', SCOPES)
            creds = flow.run_local_server(port=0)
        # Save the credentials for the next run
        with open('token.pickle', 'wb') as token:
            pickle.dump(creds, token)

    return build('gmail', 'v1', credentials=creds)

def poll_unread_emails():
    service = get_gmail_service()
    if not service:
        return
        
    print("Checking unread emails in Gmail...")
    try:
        results = service.users().messages().list(userId='me', q='is:unread').execute()
        messages = results.get('messages', [])
    except Exception as e:
        print("Failed to contact Gmail API:", e)
        return

    if not messages:
        print("No new unread messages in your inbox.")
        return

    print(f"Found {len(messages)} unread email(s). Processing...")
    for msg in messages:
        try:
            # Fetch full email details
            msg_detail = service.users().messages().get(userId='me', id=msg['id'], format='full').execute()
            payload = msg_detail.get('payload', {})
            headers = payload.get('headers', [])
            
            # Extract sender, subject
            subject = next((h['value'] for h in headers if h['name'].lower() == 'subject'), 'No Subject')
            sender = next((h['value'] for h in headers if h['name'].lower() == 'from'), 'Unknown Sender')
            
            snippet = msg_detail.get('snippet', '')

            # Parse display name and email address
            sender_name = sender
            sender_email = sender
            if '<' in sender:
                parts = sender.split('<')
                sender_name = parts[0].strip().replace('"', '')
                sender_email = parts[1].replace('>', '').strip()

            print(f"\nAnalyzing: '{subject}'")
            print(f"From: {sender_name} <{sender_email}>")

            # Forward to local ShieldAI engine
            res = requests.post(API_SIMULATE_URL, json={
                "sender_name": sender_name,
                "sender_email": sender_email,
                "recipient_email": "finance@acme.com", # Target mock mailbox
                "subject": subject,
                "body": snippet,
                "channel": "google"
            })
            
            if res.ok:
                analysis = res.json()
                print(f"ShieldAI Scanner Verdict: {analysis['verdict']} (Score: {analysis['risk_score']})")
                if analysis['verdict'] != 'CLEAN':
                    print(f"Threat Signals Triggered: {', '.join(analysis['signals'])}")
                
                # Mark as read so we don't scan it again next poll
                service.users().messages().batchModify(
                    userId='me',
                    body={'ids': [msg['id']], 'removeLabelIds': ['UNREAD']}
                ).execute()
                print("Email processed and marked as read.")
            else:
                err_text = res.text
                print(f"Failed to post to ShieldAI engine: {err_text}")
        except Exception as ex:
            print(f"Error processing message {msg['id']}: {ex}")

import time

if __name__ == '__main__':
    print("==========================================================")
    print("    ShieldAI Local Real-Time Gmail Scanner Active")
    print("    Polling interval: 30 seconds. Press CTRL+C to exit.")
    print("==========================================================")
    
    while True:
        try:
            poll_unread_emails()
        except KeyboardInterrupt:
            print("\nScanner stopped by user.")
            break
        except Exception as e:
            print(f"Error in scanner loop: {e}")
        
        time.sleep(30)
