/**
 * One line of document-workspace chrome, under the Reports tabs and above
 * the table.
 *
 * It exists for one reason: the table's own toolbar belongs to DataTable
 * and is shared by every view — the app-wide visual pass owns it. This is
 * where the workspace says what the tab is holding, without reaching into
 * a component that another change is restyling.
 *
 * Nothing here is decorative: a count, and the sentence that stops
 * somebody concluding the store is broken when it is simply empty.
 */
import { Box, Typography, alpha } from '@mui/material'
import { neon } from '../theme'
import { TYPE } from './reportStyles'

export function ReportsHeaderBar({ tab }: { tab: 'reports' | 'archive' }) {
  return (
    <Box sx={{ px: 2, pb: 0.4 }}>
      <Typography sx={{ fontSize: TYPE.label, color: alpha(neon.muted, 0.9) }}>
        {tab === 'archive'
          ? 'Archived reports. Open one to read it, or return it to the reports table.'
          : 'Select a report’s status to update its review or customer sharing.'}
      </Typography>
    </Box>
  )
}
