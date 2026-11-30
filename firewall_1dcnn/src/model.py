"""
Deep Learning Models for 7-Class Network Traffic Classification:
  1) Initial1DCNN (Exp1 Baseline): Initial 3-stage 1D-CNN with AdaptiveAvgPool1d(4) (97,959 params).
  2) Traffic1DCNN (Exp2 Proposed): Improved ONNX-native 3-stage 1D-CNN preserving positional
     feature granularity (52 -> 26 -> 13, 126,503 params, ~0.49 MB ONNX).
  3) BaselineMLP (Comparison): Parameter-matched dense MLP (113,799 params) on identical data.
"""

import torch
import torch.nn as nn


class Initial1DCNN(nn.Module):
    """Exp1 initial architecture (retained to evaluate saved exp1_initial_1dcnn.pth)."""

    def __init__(self, num_features: int = 52, num_classes: int = 7):
        super().__init__()
        self.num_features = num_features
        self.num_classes = num_classes
        self.stage1 = nn.Sequential(
            nn.Conv1d(1, 32, kernel_size=3, padding=1, bias=False),
            nn.BatchNorm1d(32),
            nn.ReLU(inplace=True),
            nn.MaxPool1d(kernel_size=2, stride=2),
            nn.Dropout(0.10),
        )
        self.stage2 = nn.Sequential(
            nn.Conv1d(32, 64, kernel_size=3, padding=1, bias=False),
            nn.BatchNorm1d(64),
            nn.ReLU(inplace=True),
            nn.MaxPool1d(kernel_size=2, stride=2),
            nn.Dropout(0.15),
        )
        self.stage3 = nn.Sequential(
            nn.Conv1d(64, 128, kernel_size=3, padding=1, bias=False),
            nn.BatchNorm1d(128),
            nn.ReLU(inplace=True),
            nn.AdaptiveAvgPool1d(4),
            nn.Dropout(0.20),
        )
        self.classifier = nn.Sequential(
            nn.Flatten(),
            nn.Linear(128 * 4, 128, bias=False),
            nn.BatchNorm1d(128),
            nn.ReLU(inplace=True),
            nn.Dropout(0.25),
            nn.Linear(128, num_classes),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        if x.dim() == 2:
            x = x.unsqueeze(1)
        x = self.stage1(x)
        x = self.stage2(x)
        x = self.stage3(x)
        return self.classifier(x)


class Traffic1DCNN(nn.Module):
    """
    Proposed Improved ONNX-Native Lightweight 3-Stage 1D-CNN (Exp2).
    Input:  (N, 1, 52)
    Stage1: Conv1d(1 -> 32, k=3, p=1) + BN + ReLU + MaxPool1d(2)   -> (N, 32, 26)
    Stage2: Conv1d(32 -> 64, k=3, p=1) + BN + ReLU + MaxPool1d(2)  -> (N, 64, 13)
    Stage3: Conv1d(64 -> 64, k=3, p=1) + BN + ReLU                 -> (N, 64, 13)
    Head:   Flatten(832) -> Linear(832 -> 128) + BN + ReLU + Dropout(0.15) -> Linear(128 -> 7)
    """

    def __init__(self, num_features: int = 52, num_classes: int = 7):
        super().__init__()
        self.num_features = num_features
        self.num_classes = num_classes
        pooled_len = num_features // 4  # 52 -> 26 -> 13

        self.stage1 = nn.Sequential(
            nn.Conv1d(1, 32, kernel_size=3, padding=1, bias=False),
            nn.BatchNorm1d(32),
            nn.ReLU(inplace=True),
            nn.MaxPool1d(kernel_size=2, stride=2),
        )
        self.stage2 = nn.Sequential(
            nn.Conv1d(32, 64, kernel_size=3, padding=1, bias=False),
            nn.BatchNorm1d(64),
            nn.ReLU(inplace=True),
            nn.MaxPool1d(kernel_size=2, stride=2),
        )
        self.stage3 = nn.Sequential(
            nn.Conv1d(64, 64, kernel_size=3, padding=1, bias=False),
            nn.BatchNorm1d(64),
            nn.ReLU(inplace=True),
        )
        self.classifier = nn.Sequential(
            nn.Flatten(),
            nn.Linear(64 * pooled_len, 128, bias=False),
            nn.BatchNorm1d(128),
            nn.ReLU(inplace=True),
            nn.Dropout(0.15),
            nn.Linear(128, num_classes),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        if x.dim() == 2:
            x = x.unsqueeze(1)
        x = self.stage1(x)
        x = self.stage2(x)
        x = self.stage3(x)
        return self.classifier(x)


class BaselineMLP(nn.Module):
    """Parameter-matched MLP baseline (~114K params) trained on identical data."""

    def __init__(self, num_features: int = 52, num_classes: int = 7):
        super().__init__()
        self.net = nn.Sequential(
            nn.Flatten(),
            nn.Linear(num_features, 256, bias=False),
            nn.BatchNorm1d(256),
            nn.ReLU(inplace=True),
            nn.Dropout(0.15),
            nn.Linear(256, 256, bias=False),
            nn.BatchNorm1d(256),
            nn.ReLU(inplace=True),
            nn.Dropout(0.15),
            nn.Linear(256, 128, bias=False),
            nn.BatchNorm1d(128),
            nn.ReLU(inplace=True),
            nn.Dropout(0.15),
            nn.Linear(128, num_classes),
        )

    def forward(self, x: torch.Tensor) -> torch.Tensor:
        return self.net(x)


def count_parameters(model: nn.Module) -> int:
    return sum(p.numel() for p in model.parameters() if p.requires_grad)


if __name__ == "__main__":
    dummy = torch.randn(4, 1, 52)
    for cls in (Initial1DCNN, Traffic1DCNN, BaselineMLP):
        m = cls()
        print(f"{cls.__name__:<14} output: {m(dummy).shape}, params: {count_parameters(m):,}")
