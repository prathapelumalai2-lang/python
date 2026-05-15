import base64
import json
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework.permissions import IsAuthenticated
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Random import get_random_bytes
from django.core.cache import cache
from .models import ChatMessage

class KeyExchangeView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        # Expects frontend RSA public key in base64 SPKI format
        public_key_b64 = request.data.get('public_key')
        if not public_key_b64:
            return Response({'error': 'Public key is required'}, status=400)

        # Decode public key
        try:
            public_key_der = base64.b64decode(public_key_b64)
            rsa_key = RSA.import_key(public_key_der)
        except Exception as e:
            return Response({'error': 'Invalid public key format'}, status=400)

        # Generate a new 256-bit AES session key for this user
        aes_session_key = get_random_bytes(32)

        # Store the AES key temporarily (e.g., in cache for 1 hour) using user.id as part of the key
        # In a production app, this could be stored in a more secure session store or encrypted database
        cache_key = f"aes_key_{request.user.id}"
        cache.set(cache_key, aes_session_key, timeout=3600)

        # Encrypt the AES key using the frontend's RSA public key
        cipher_rsa = PKCS1_OAEP.new(rsa_key)
        encrypted_aes_key = cipher_rsa.encrypt(aes_session_key)

        return Response({
            'encrypted_aes_key': base64.b64encode(encrypted_aes_key).decode('utf-8')
        })


class MessageView(APIView):
    permission_classes = [IsAuthenticated]

    def get(self, request):
        messages = ChatMessage.objects.filter(user=request.user).order_by('-timestamp')[:50]
        data = [
            {
                'id': msg.id,
                'encrypted_content': msg.encrypted_content,
                'timestamp': msg.timestamp.isoformat()
            } for msg in messages
        ]
        return Response(data)

    def post(self, request):
        # Receive encrypted message
        encrypted_payload = request.data.get('message')
        if not encrypted_payload:
            return Response({'error': 'Message required'}, status=400)

        # Retrieve AES key for user
        cache_key = f"aes_key_{request.user.id}"
        aes_key = cache.get(cache_key)

        if not aes_key:
            return Response({'error': 'Session expired, request new key exchange'}, status=401)

        # Create message record. Note: For a real app, you might re-encrypt it with a server-side
        # key before saving, or just store the client-side encrypted blob directly.
        # Here we just store the blob directly.
        # But wait, to return the server's response, we should decrypt the message to see what they said,
        # then generate a response, encrypt it with the AES key and send it back.
        try:
            payload_bytes = base64.b64decode(encrypted_payload)
            nonce = payload_bytes[:16]
            tag = payload_bytes[16:32]
            ciphertext = payload_bytes[32:]
            
            cipher_aes = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
            decrypted_data = cipher_aes.decrypt_and_verify(ciphertext, tag)
            plain_text = decrypted_data.decode('utf-8')
        except Exception as e:
            return Response({'error': 'Failed to decrypt message (invalid key or payload)'}, status=400)

        # Process the plain text
        reply_text = f"Server received: {plain_text}"

        # Encrypt the reply
        cipher_resp = AES.new(aes_key, AES.MODE_GCM)
        ciphertext_resp, tag_resp = cipher_resp.encrypt_and_digest(reply_text.encode('utf-8'))
        response_payload = base64.b64encode(cipher_resp.nonce + tag_resp + ciphertext_resp).decode('utf-8')

        # We can store the encrypted versions if we want a history. We'll store the reply.
        # (For UI simplicity, we'll store only the server's reply or we can store both)
        msg_record = ChatMessage.objects.create(
            user=request.user,
            encrypted_content=response_payload
        )

        return Response({
            'reply': response_payload,
            'id': msg_record.id,
            'timestamp': msg_record.timestamp.isoformat()
        })
