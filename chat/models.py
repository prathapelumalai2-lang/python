from django.db import models
from django.contrib.auth.models import User



class ChatMessage(models.Model):
    user = models.ForeignKey(User, on_delete=models.CASCADE)
    encrypted_content = models.TextField()
    timestamp = models.DateTimeField(auto_now_add=True)

    def __str__(self):
        return f"Message {self.id} by {self.user.username}"
