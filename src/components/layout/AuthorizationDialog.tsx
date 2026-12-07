import { motion } from 'framer-motion';
import { Shield, Lock, AlertTriangle, Check } from 'lucide-react';
import { useUIStore } from '@/stores/ui-store';
import { Dialog } from '@/components/ui/dialog';
import { Button } from '@/components/ui/button';

interface AuthorizationDialogProps {
  open: boolean;
}

export function AuthorizationDialog({ open }: AuthorizationDialogProps) {
  const acceptAuthorization = useUIStore((s) => s.acceptAuthorization);
  const setCurrentPage = useUIStore((s) => s.setCurrentPage);
  const setShowAuthorizationDialog = useUIStore((s) => s.setShowAuthorizationDialog);

  const handleAccept = () => {
    acceptAuthorization();
    setCurrentPage('capture');
  };

  const handleClose = () => {
    setShowAuthorizationDialog(false);
  };

  return (
    <Dialog open={open} onClose={handleClose} title="Authorization & Privacy Notice" showClose={false} className="max-w-xl">
      <div className="space-y-4">
        <motion.div
          className="glass-card p-4 flex items-start gap-3"
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
        >
          <div className="w-10 h-10 rounded-xl bg-primary/10 border border-primary/20 flex items-center justify-center flex-shrink-0">
            <Shield className="w-5 h-5 text-primary" />
          </div>
          <div>
            <h3 className="font-semibold text-text-primary mb-1">Authorized Use Only</h3>
            <p className="text-sm text-text-secondary">
              AegisCapture is designed exclusively for monitoring network traffic on interfaces you are authorized to use. You must only capture traffic on your own network interfaces with proper authorization.
            </p>
          </div>
        </motion.div>

        <motion.div
          className="glass-card p-4 space-y-2"
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.1 }}
        >
          <h4 className="font-semibold text-text-primary flex items-center gap-2">
            <Lock className="w-4 h-4 text-success" />
            Privacy Commitment
          </h4>
          <ul className="text-sm text-text-secondary space-y-1.5">
            {[
              'All packet data is stored locally on your device',
              'No data is uploaded to any cloud service',
              'Sensitive payload content is redacted by default in exports',
              'Capture requires explicit interface selection and confirmation',
            ].map((item, i) => (
              <li key={i} className="flex items-start gap-2">
                <Check className="w-4 h-4 text-success flex-shrink-0 mt-0.5" />
                <span>{item}</span>
              </li>
            ))}
          </ul>
        </motion.div>

        <motion.div
          className="bg-warning/5 border border-warning/20 rounded-xl p-4"
          initial={{ opacity: 0, y: 10 }}
          animate={{ opacity: 1, y: 0 }}
          transition={{ delay: 0.2 }}
        >
          <h4 className="font-semibold text-text-primary flex items-center gap-2 mb-2">
            <AlertTriangle className="w-4 h-4 text-warning" />
            Prohibited Uses
          </h4>
          <p className="text-sm text-text-secondary">
            Do not use this tool for: unauthorized monitoring, remote capture, packet injection, port scanning, credential theft, stealth operations, exploitation, evasion, or data exfiltration.
          </p>
        </motion.div>

        <div className="flex items-center gap-3 pt-2">
          <Button variant="primary" onClick={handleAccept} className="flex-1">
            I Understand & Authorize Use
          </Button>
          <Button variant="ghost" onClick={handleClose}>
            Cancel
          </Button>
        </div>
        <p className="text-xs text-text-tertiary text-center">
          By clicking authorize, you confirm you have proper authorization to capture traffic on your selected interface.
        </p>
      </div>
    </Dialog>
  );
}