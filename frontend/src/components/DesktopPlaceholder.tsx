import { Box, Button, CircularProgress, Typography, alpha } from '@mui/material'

/** The panel before a socket exists, and the failures that look alike but
 *  are not: "no desktop socket on this server", "the browser is up but the
 *  viewer closed", and "not asked yet".
 *
 *  `busy` is a spinner, not a button: the one case that must never look
 *  like an offer is the one where the click would do nothing. */
export function DesktopPlaceholder({ children, button, busy }: {
  children: React.ReactNode
  button?: { label: string; onClick: () => void; disabled?: boolean }
  busy?: boolean
}) {
  return (
    <Box sx={{
      flex: 1, minHeight: 0, display: 'flex', flexDirection: 'column',
      alignItems: 'center', justifyContent: 'center', gap: 1.5, p: 3,
      textAlign: 'center', bgcolor: alpha('#000', 0.35), borderRadius: 1,
      border: (t) => `1px dashed ${alpha(t.palette.grey[500], 0.4)}`,
    }}>
      {busy && <CircularProgress size={18} />}
      <Typography sx={{ color: 'grey.400', fontSize: 12.5, maxWidth: 520 }}>
        {children}
      </Typography>
      {button && (
        <Button variant="outlined" size="small" onClick={button.onClick}
          disabled={button.disabled}>
          {button.label}
        </Button>
      )}
    </Box>
  )
}
