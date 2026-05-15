from django.urls import path
from .views import KeyExchangeView, MessageView

urlpatterns = [
    path('key-exchange/', KeyExchangeView.as_view(), name='key_exchange'),
    path('messages/', MessageView.as_view(), name='messages'),
]
