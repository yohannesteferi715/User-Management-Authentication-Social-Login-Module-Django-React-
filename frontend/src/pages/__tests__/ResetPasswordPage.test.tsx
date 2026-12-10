import { screen, waitFor } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { Route, Routes } from 'react-router-dom';
import { ResetPasswordPage } from '../ResetPasswordPage';
import { renderWithProviders } from '@/test/utils';

const mockValidateResetToken = vi.fn();
const mockConfirmPasswordReset = vi.fn();
const mockNavigate = vi.fn();

vi.mock('react-router-dom', async (importOriginal) => {
  const actual = await importOriginal<typeof import('react-router-dom')>();
  return {
    ...actual,
    useNavigate: () => mockNavigate,
  };
});

vi.mock('@/services/authApi', async (importOriginal) => {
  const actual = await importOriginal<typeof import('@/services/authApi')>();
  return {
    ...actual,
    useValidateResetTokenMutation: () => [
      mockValidateResetToken,
      { isLoading: false },
    ],
    useConfirmPasswordResetMutation: () => [
      mockConfirmPasswordReset,
      { isLoading: false },
    ],
  };
});

describe('ResetPasswordPage', () => {
  beforeEach(() => {
    mockValidateResetToken.mockReset();
    mockConfirmPasswordReset.mockReset();
    mockNavigate.mockReset();
  });

  it('shows invalid link notice immediately when uid or token is missing', () => {
    renderWithProviders(
      <Routes>
        <Route path="/reset-password" element={<ResetPasswordPage />} />
      </Routes>,
      { routerInitialEntries: ['/reset-password'] },
    );

    expect(mockValidateResetToken).not.toHaveBeenCalled();
    expect(screen.getByText(/invalid or expired link/i)).toBeInTheDocument();
    expect(screen.getByRole('link', { name: /request a new reset link/i })).toHaveAttribute(
      'href',
      '/forgot-password',
    );
  });

  it('shows expired link state when backend token validation fails', async () => {
    mockValidateResetToken.mockReturnValue({
      unwrap: vi.fn().mockRejectedValue({
        data: { valid: false, detail: 'This password reset link is invalid or has expired.' },
      }),
    });

    renderWithProviders(<ResetPasswordPage />, {
      routerInitialEntries: ['/reset-password?uid=MQ&token=bad-token'],
    });

    await waitFor(() => {
      expect(mockValidateResetToken).toHaveBeenCalledWith({
        uid: 'MQ',
        token: 'bad-token',
      });
      expect(screen.getByText(/invalid or has expired/i)).toBeInTheDocument();
    });
  });

  it('validates passwords locally and completes reset on valid submission', async () => {
    const user = userEvent.setup();
    mockValidateResetToken.mockReturnValue({
      unwrap: vi.fn().mockResolvedValue({
        valid: true,
        message: 'Password reset link is valid.',
      }),
    });
    mockConfirmPasswordReset.mockReturnValue({
      unwrap: vi.fn().mockResolvedValue({
        message: 'Your password has been reset successfully. You can now sign in with your new password.',
      }),
    });

    renderWithProviders(<ResetPasswordPage />, {
      routerInitialEntries: ['/reset-password?uid=MQ&token=good-token'],
    });

    await waitFor(() => {
      expect(screen.getByLabelText(/^new password/i)).toBeInTheDocument();
    });

    await user.type(screen.getByLabelText(/^new password/i), 'short');
    await user.type(screen.getByLabelText(/confirm new password/i), 'mismatch');
    await user.click(screen.getByRole('button', { name: /reset password/i }));

    expect(screen.getByText(/password must be at least 8 characters long/i)).toBeInTheDocument();
    expect(screen.getByText(/passwords do not match/i)).toBeInTheDocument();
    expect(mockConfirmPasswordReset).not.toHaveBeenCalled();

    await user.clear(screen.getByLabelText(/^new password/i));
    await user.clear(screen.getByLabelText(/confirm new password/i));
    await user.type(screen.getByLabelText(/^new password/i), 'NewStrongPass99!');
    await user.type(screen.getByLabelText(/confirm new password/i), 'NewStrongPass99!');
    await user.click(screen.getByRole('button', { name: /reset password/i }));

    await waitFor(() => {
      expect(mockConfirmPasswordReset).toHaveBeenCalledWith({
        uid: 'MQ',
        token: 'good-token',
        new_password: 'NewStrongPass99!',
        new_password2: 'NewStrongPass99!',
      });
      expect(mockNavigate).toHaveBeenCalledWith('/login', {
        replace: true,
        state: {
          successMessage:
            'Your password has been reset successfully. You can now sign in with your new password.',
        },
      });
    });
  });

  it('displays server field errors returned on password confirmation', async () => {
    const user = userEvent.setup();
    mockValidateResetToken.mockReturnValue({
      unwrap: vi.fn().mockResolvedValue({ valid: true }),
    });
    mockConfirmPasswordReset.mockReturnValue({
      unwrap: vi.fn().mockRejectedValue({
        data: { new_password: ['This password is too common.'] },
      }),
    });

    renderWithProviders(<ResetPasswordPage />, {
      routerInitialEntries: ['/reset-password?uid=MQ&token=good-token'],
    });

    await waitFor(() => {
      expect(screen.getByLabelText(/^new password/i)).toBeInTheDocument();
    });

    await user.type(screen.getByLabelText(/^new password/i), 'password123');
    await user.type(screen.getByLabelText(/confirm new password/i), 'password123');
    await user.click(screen.getByRole('button', { name: /reset password/i }));

    await waitFor(() => {
      expect(screen.getByText(/this password is too common\./i)).toBeInTheDocument();
    });
  });
});
