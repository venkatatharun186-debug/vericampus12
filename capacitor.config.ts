const config = {
  appId: 'edu.vericampus.attendance',
  appName: 'VeriCampus Attendance',
  webDir: 'dist',
  server: {
    androidScheme: 'https',
  },
  plugins: {
    BluetoothLe: {
      displayStrings: {
        scanning: 'Scanning for classroom BLE beacons...',
        cancel: 'Cancel',
        availableDevices: 'Nearby Classroom Beacons',
        noDeviceFound: 'No classroom beacons detected',
      },
    },
  },
};

export default config;
