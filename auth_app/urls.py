from django.urls import path
from rest_framework_simplejwt.views import TokenRefreshView
from .views import PublicKeyView, SecureLoginView, LogoutView

urlpatterns = [
    path('security/public-key/', PublicKeyView.as_view(), name='public-key'),
    path('auth/login/', SecureLoginView.as_view(), name='secure-login'),
    path('auth/refresh/', TokenRefreshView.as_view(), name='token_refresh'),
    path('auth/logout/', LogoutView.as_view(), name='logout'),
]
