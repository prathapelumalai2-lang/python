import os
import time
import base64
from django.conf import settings
from django.contrib.auth import authenticate
from rest_framework.views import APIView
from rest_framework.response import Response
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework.permissions import AllowAny, IsAuthenticated
from rest_framework import status
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from rest_framework.throttling import AnonRateThrottle

import logging
logger = logging.getLogger('django.security.audit')

class LoginRateThrottle(AnonRateThrottle):
    rate = '5/minute'

class PublicKeyView(APIView):
    permission_classes = [AllowAny]
    
    def get(self, request):
        if not os.path.exists(settings.RSA_PUBLIC_KEY_PATH):
            return Response({"error": "Public key not available."}, status=status.HTTP_500_INTERNAL_SERVER_ERROR)
            
        with open(settings.RSA_PUBLIC_KEY_PATH, "r") as f:
            public_key_data = f.read()
            
        return Response({"public_key": public_key_data})

class SecureLoginView(APIView):
    permission_classes = [AllowAny]
    throttle_classes = [LoginRateThrottle]

    def post(self, request):
        username = request.data.get("username")
        encrypted_payload = request.data.get("encrypted_payload")

        if not username or not encrypted_payload:
            return Response({"error": "Missing credentials."}, status=status.HTTP_400_BAD_REQUEST)

        # 1. Load Private Key
        with open(settings.RSA_PRIVATE_KEY_PATH, "rb") as f:
            private_key = RSA.import_key(f.read())
            
        # 2. Decrypt Payload
        try:
            cipher_rsa = PKCS1_OAEP.new(private_key)
            decoded_payload = base64.b64decode(encrypted_payload)
            decrypted_bytes = cipher_rsa.decrypt(decoded_payload)
            decrypted_text = decrypted_bytes.decode('utf-8')
        except Exception as e:
            logger.warning(f"Login failure: decryption error for {username}")
            return Response({"error": "Invalid payload encryption."}, status=status.HTTP_400_BAD_REQUEST)

        # Payload format: "password::timestamp"
        try:
            password, ts_str = decrypted_text.split("::")
            client_ts = int(ts_str)
        except ValueError:
            logger.warning(f"Login failure: malformed payload for {username}")
            return Response({"error": "Malformed payload."}, status=status.HTTP_400_BAD_REQUEST)

        # 3. Check Replay Attack (allow max 30 seconds difference)
        current_ts = int(time.time() * 1000) # Javascript timestamp is ms
        if abs(current_ts - client_ts) > 30000:
            logger.warning(f"Login failure: replay attack detected for {username}. Time diff: {abs(current_ts - client_ts)}ms")
            return Response({"error": "Request expired (replay attack)."}, status=status.HTTP_401_UNAUTHORIZED)

        # 4. Authenticate
        user = authenticate(username=username, password=password)
        if user is None:
            logger.warning(f"Login failure: invalid credentials for {username}")
            return Response({"error": "Invalid credentials."}, status=status.HTTP_401_UNAUTHORIZED)
            
        logger.info(f"Audit log: Successful login for {username}")

        # 5. Generate JWT
        refresh = RefreshToken.for_user(user)

        return Response({
            'refresh': str(refresh),
            'access': str(refresh.access_token),
            'username': user.username
        })

class LogoutView(APIView):
    permission_classes = [IsAuthenticated]

    def post(self, request):
        try:
            refresh_token = request.data["refresh"]
            token = RefreshToken(refresh_token)
            token.blacklist()
            return Response(status=status.HTTP_205_RESET_CONTENT)
        except Exception as e:
            return Response({"error": "Bad request."}, status=status.HTTP_400_BAD_REQUEST)
